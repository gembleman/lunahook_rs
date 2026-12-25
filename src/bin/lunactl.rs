#![cfg(windows)]
#![allow(unsafe_op_in_unsafe_fn)]

use lunahook_rs::hookcode::{self, AddressToModule};
use lunahook_rs::params::{HookType, RawHookParam};
use lunahook_rs::protocol::{
    COMPATIBLE_SIG_BYTES, CP_UTF8, PIPE_BUFFER_SIZE, RpcHeader, SearchParam, TextOutputHeader,
    ThreadParam, VERSION_WIRE_SIZE, rpc_id,
};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

static LOG_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);

fn append_log(line: &str) {
    use std::io::Write;

    let mut guard = LOG_FILE.lock().unwrap();
    if let Some(file) = guard.as_mut() {
        let _ = writeln!(file, "{line}");
    }
}

macro_rules! println {
    () => {{
        std::println!();
        append_log("");
    }};
    ($($arg:tt)*) => {{
        let line = format!($($arg)*);
        std::println!("{line}");
        append_log(&line);
    }};
}

macro_rules! eprintln {
    () => {{
        std::eprintln!();
        append_log("");
    }};
    ($($arg:tt)*) => {{
        let line = format!($($arg)*);
        std::eprintln!("{line}");
        append_log(&line);
    }};
}

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Globalization::{IsDBCSLeadByteEx, MultiByteToWideChar};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows_sys::Win32::System::ProcessStatus::{
    EnumProcessModules, GetModuleBaseNameW, GetModuleInformation, MODULEINFO,
};
use windows_sys::Win32::System::SystemInformation::{
    GetNativeSystemInfo, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_IA64, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateRemoteThread, GetExitCodeThread, IsWow64Process, OpenProcess,
    PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE, SetEvent, WaitForSingleObject,
};

const MAX_CHECK_FILE_UNITS: usize = (PIPE_BUFFER_SIZE - std::mem::size_of::<i32>()) / 2;
const MAX_CHECK_FILES: usize = 16_384;
const MAX_CHECK_FILE_TOTAL_UNITS: usize = 1 << 20;
const MAX_CHECK_DIRECTORY_ENTRIES: usize = 65_536;

struct Args {
    pid: u32,
    dll: String,
    search: bool,
    force_search: bool,
    search_ms: u32,
    search_span: u64,
    search_from: u64,
    install: usize,
    stream_secs: u64,
    codepage: u32,
    flush_ms: u64,
    out: String,
    log: String,
    add_hooks: Vec<String>,
    remove_hooks: Vec<String>,
    probe_hooks: Vec<String>,
    probe_slots: u32,
    probe_depth: u32,
    restore_hooks: bool,
}

fn parse_args_from(values: impl IntoIterator<Item = String>) -> Args {
    let mut args = Args {
        pid: 0,
        dll: String::new(),
        search: false,
        force_search: false,
        search_ms: 8000,
        search_span: 0,
        search_from: 0,
        install: 5,
        stream_secs: 60,
        codepage: 0,
        flush_ms: DEFAULT_FLUSH_MS,
        out: String::new(),
        log: "lunactl.log".to_string(),
        add_hooks: Vec::new(),
        remove_hooks: Vec::new(),
        probe_hooks: Vec::new(),
        probe_slots: 0,
        probe_depth: 0,
        restore_hooks: false,
    };
    let mut iter = values.into_iter();
    while let Some(flag) = iter.next() {
        let mut take_u64 = || -> u64 { iter.next().and_then(|v| v.parse().ok()).unwrap_or(0) };
        match flag.as_str() {
            "--pid" => args.pid = take_u64() as u32,
            "--dll" => args.dll = iter.next().unwrap_or_default(),
            "--search" => args.search = true,
            "--no-search" => args.search = false,
            "--force-search" => args.force_search = true,
            "--search-ms" => args.search_ms = take_u64() as u32,
            "--search-span" => args.search_span = take_u64(),
            "--search-from" => args.search_from = take_u64(),
            "--install" => args.install = take_u64() as usize,
            "--stream-secs" => args.stream_secs = take_u64(),
            "--codepage" => args.codepage = take_u64() as u32,
            "--flush-ms" => args.flush_ms = take_u64(),
            "--out" => args.out = iter.next().unwrap_or_default(),
            "--log" => args.log = iter.next().unwrap_or_default(),
            "--no-log" => args.log.clear(),
            "--add-hook" => args.add_hooks.push(iter.next().unwrap_or_default()),
            "--remove-hook" => args.remove_hooks.push(iter.next().unwrap_or_default()),
            "--probe-hook" => args.probe_hooks.push(iter.next().unwrap_or_default()),
            "--probe-slots" => args.probe_slots = take_u64() as u32,
            "--probe-depth" => args.probe_depth = take_u64() as u32,
            "--restore-hooks" | "--reload-engine-hooks" => args.restore_hooks = true,
            other => eprintln!("unknown flag {other}"),
        }
    }
    args
}

fn parse_args() -> Args {
    let args = parse_args_from(std::env::args().skip(1));
    if args.pid == 0 {
        eprintln!(
            "usage: lunactl --pid <pid> --dll <path> [--add-hook <code>] [--remove-hook <code|address>] [--restore-hooks] [--search] [--force-search] [--search-ms <ms>] [--install <n>] [--stream-secs <s>] [--codepage <cp>] [--flush-ms <ms>] [--out <path>] [--log <path>] [--no-log]"
        );
        std::process::exit(2);
    }
    args
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn utf16_to_string(bytes: &[u8]) -> String {
    let even_len = bytes.len() & !1;
    let bytes = &bytes[..even_len];
    let pairs = bytes.as_chunks::<2>().0;
    let units = pairs
        .iter()
        .position(|pair| *pair == [0, 0])
        .unwrap_or(pairs.len());
    String::from_utf16le_lossy(&bytes[..units * 2])
}

static FORCED_CODEPAGE: AtomicU64 = AtomicU64::new(0);

fn ansi_codepage() -> u32 {
    unsafe { windows_sys::Win32::Globalization::GetACP() as u32 }
}

fn effective_codepage(codepage: u32) -> u32 {
    let forced = FORCED_CODEPAGE.load(Ordering::Relaxed) as u32;
    if forced != 0 {
        return forced;
    }
    if codepage == 0 {
        ansi_codepage()
    } else {
        codepage
    }
}

fn codepage_to_string(codepage: u32, bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    unsafe {
        let need = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if need <= 0 {
            return None;
        }
        let mut units = vec![0u16; need as usize];
        let written = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            units.as_mut_ptr(),
            need,
        );
        if written <= 0 {
            None
        } else {
            units.truncate(written as usize);
            Some(String::from_utf16_lossy(&units))
        }
    }
}

fn decode_payload(hook_type: u64, codepage: u32, payload: &[u8]) -> String {
    if hook_type & HookType::CODEC_UTF16.bits() != 0 {
        utf16_to_string(payload)
    } else if hook_type & HookType::CODEC_UTF32.bits() != 0 {
        let mut out = String::new();
        for quad in payload.as_chunks::<4>().0 {
            if quad.iter().all(|&b| b == 0) {
                break;
            }
            let cp = u32::from_le_bytes([quad[0], quad[1], quad[2], quad[3]]);
            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
        }
        out
    } else if hook_type & HookType::CODEC_UTF8.bits() != 0 {
        let end = payload
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(payload.len());
        String::from_utf8_lossy(&payload[..end]).into_owned()
    } else {
        codepage_to_string(effective_codepage(codepage), payload)
            .unwrap_or_else(|| String::from_utf8_lossy(payload).into_owned())
    }
}

#[derive(Clone, Copy)]
struct SendHandle(pub HANDLE);
unsafe impl Send for SendHandle {}

fn win_err(context: &str) -> String {
    format!("{context} failed: {}", std::io::Error::last_os_error())
}

unsafe fn target_is_64_bit(process: HANDLE) -> Result<bool, String> {
    let mut system_info: SYSTEM_INFO = std::mem::zeroed();
    GetNativeSystemInfo(&raw mut system_info);
    let os_is_64 = system_info.Anonymous.Anonymous.wProcessorArchitecture
        == PROCESSOR_ARCHITECTURE_AMD64
        || system_info.Anonymous.Anonymous.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_IA64;
    if !os_is_64 {
        return Ok(false);
    }
    let mut wow64 = 0;
    if IsWow64Process(process, &raw mut wow64) == 0 {
        return Err(win_err("IsWow64Process"));
    }
    Ok(wow64 == 0)
}

fn validated_dll_path(dll_path: &str, target_is_64: bool) -> Result<String, String> {
    if dll_path.is_empty() {
        return Err("cannot inject an empty DLL path".to_string());
    }
    let path = fs::canonicalize(Path::new(dll_path))
        .map_err(|error| format!("DLL path is not accessible ({dll_path:?}): {error}"))?;
    let image =
        fs::read(&path).map_err(|error| format!("cannot read DLL image {path:?}: {error}"))?;
    if image.len() < 0x40 || &image[..2] != b"MZ" {
        return Err(format!("DLL path is not a PE image: {path:?}"));
    }
    let pe_offset = u32::from_le_bytes(image[0x3c..0x40].try_into().unwrap()) as usize;
    if pe_offset.checked_add(6).is_none()
        || image.len() < pe_offset + 6
        || &image[pe_offset..pe_offset + 4] != b"PE\0\0"
    {
        return Err(format!("DLL path has an invalid PE header: {path:?}"));
    }
    let machine = u16::from_le_bytes(image[pe_offset + 4..pe_offset + 6].try_into().unwrap());
    let image_is_64 = match machine {
        0x8664 => true,
        0x014c => false,
        _ => {
            return Err(format!(
                "DLL image has unsupported machine 0x{machine:04x}: {path:?}"
            ));
        }
    };
    if image_is_64 != target_is_64 {
        return Err(format!(
            "DLL bitness mismatch: target is {}, but {path:?} is {}",
            if target_is_64 { "x64" } else { "x86" },
            if image_is_64 { "x64" } else { "x86" },
        ));
    }
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("DLL path is not valid Unicode: {path:?}"))
}

struct RemoteAlloc {
    process: HANDLE,
    address: *mut core::ffi::c_void,
}

impl Drop for RemoteAlloc {
    fn drop(&mut self) {
        unsafe {
            let _ = VirtualFreeEx(self.process, self.address, 0, MEM_RELEASE);
        }
    }
}

unsafe fn safe_inject(process: HANDLE, dll_path: &str) -> bool {
    let path_wide = wide(dll_path);
    let bytes = path_wide.len() * std::mem::size_of::<u16>();
    let remote = VirtualAllocEx(
        process,
        std::ptr::null(),
        bytes,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE,
    );
    if remote.is_null() {
        eprintln!("{}", win_err("VirtualAllocEx"));
        return false;
    }
    let remote = RemoteAlloc {
        process,
        address: remote,
    };
    let mut written = 0usize;
    let wrote = WriteProcessMemory(
        process,
        remote.address,
        path_wide.as_ptr().cast(),
        bytes,
        &raw mut written,
    ) != 0
        && written == bytes;
    if !wrote {
        eprintln!("{}", win_err("WriteProcessMemory"));
        return false;
    }

    let kernel32 = GetModuleHandleW(wide("kernel32.dll").as_ptr());
    let load_library = match GetProcAddress(kernel32, c"LoadLibraryW".to_bytes_with_nul().as_ptr())
    {
        Some(address) => address,
        None => {
            eprintln!("GetProcAddress(LoadLibraryW) failed");
            return false;
        }
    };
    let load_library: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32 =
        std::mem::transmute(load_library);
    let thread = CreateRemoteThread(
        process,
        std::ptr::null(),
        0,
        Some(load_library),
        remote.address,
        0,
        std::ptr::null_mut(),
    );
    if thread.is_null() {
        eprintln!("{}", win_err("CreateRemoteThread"));
        return false;
    }
    let completed = WaitForSingleObject(thread, 15_000) == WAIT_OBJECT_0;
    if !completed {
        eprintln!("remote LoadLibraryW thread did not exit in time");
        std::mem::forget(remote);
    }
    let mut module = 0u32;
    let _ = GetExitCodeThread(thread, &raw mut module);
    CloseHandle(thread);
    if completed && module == 0 {
        eprintln!("LoadLibraryW returned NULL (already injected? continuing)");
    }
    completed
}

unsafe fn yapi_inject(process: HANDLE, dll_path: &str, target_is_64: bool) -> bool {
    let path_wide = wide(dll_path);
    let path_bytes = std::slice::from_raw_parts(
        path_wide.as_ptr().cast::<u8>(),
        path_wide.len() * std::mem::size_of::<u16>(),
    );
    let mut remote_path = match yapi::ProcessWriter::new(process, path_bytes, PAGE_READWRITE) {
        Ok(writer) => writer,
        Err(error) => {
            eprintln!("yapi path allocation failed: {error}");
            return false;
        }
    };
    let mut call = match yapi::YAPICall::<u32>::new(process, "kernel32.dll", "LoadLibraryW", false)
    {
        Ok(call) => call,
        Err(error) => {
            eprintln!("yapi LoadLibraryW lookup failed: {error}");
            return false;
        }
    };

    if target_is_64
        && call.yapi_arch.host_arch == yapi::Architecture::X64
        && call.yapi_arch.func_arch == yapi::Architecture::X64
    {
        call = call.set_dw64_ret(true);
    }
    let result = match call
        .with_timeout(Duration::from_secs(15))
        .call_function(&[remote_path.address().as_ptr() as usize as u64])
    {
        Ok(result) => result,
        Err(error) => {
            remote_path.dont_free();
            eprintln!("yapi LoadLibraryW call failed: {error}");
            return false;
        }
    };
    if result == 0 {
        eprintln!("LoadLibraryW returned NULL (already injected? continuing)");
    } else {
        println!("injected, remote module handle {result:#x}");
    }
    true
}

unsafe fn loaded_module_paths(process: HANDLE) -> Vec<PathBuf> {
    use windows_sys::Win32::System::ProcessStatus::{
        EnumProcessModulesEx, GetModuleFileNameExW, LIST_MODULES_ALL,
    };

    let mut handles = [std::ptr::null_mut(); 1024];
    let mut needed = 0u32;
    if EnumProcessModulesEx(
        process,
        handles.as_mut_ptr(),
        (handles.len() * std::mem::size_of::<HANDLE>()) as u32,
        &raw mut needed,
        LIST_MODULES_ALL,
    ) == 0
    {
        return Vec::new();
    }
    let count = (needed as usize / std::mem::size_of::<HANDLE>()).min(handles.len());
    let mut paths = Vec::new();
    for &module in &handles[..count] {
        let mut buffer = [0u16; 260];
        let length = GetModuleFileNameExW(process, module, buffer.as_mut_ptr(), 260);
        if length == 0 {
            continue;
        }
        paths.push(PathBuf::from(OsString::from_wide(
            &buffer[..length as usize],
        )));
    }
    paths
}

unsafe fn already_injected(process: HANDLE, dll_path: &str) -> bool {
    let Ok(wanted) = fs::canonicalize(Path::new(dll_path)) else {
        return false;
    };
    loaded_module_paths(process)
        .into_iter()
        .any(|path| fs::canonicalize(&path).is_ok_and(|path| path == wanted))
}

fn inject(pid: u32, dll_path: &str) -> bool {
    println!("injecting \"{dll_path}\" into pid {pid}");
    unsafe {
        let process = OpenProcess(
            PROCESS_CREATE_THREAD
                | PROCESS_QUERY_INFORMATION
                | PROCESS_VM_OPERATION
                | PROCESS_VM_WRITE
                | PROCESS_VM_READ,
            0,
            pid,
        );
        if process.is_null() {
            eprintln!("{}", win_err("OpenProcess"));
            return false;
        }
        let target_is_64 = match target_is_64_bit(process) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("cannot determine target architecture: {error}");
                CloseHandle(process);
                return false;
            }
        };
        let launcher_is_64 = cfg!(target_arch = "x86_64");
        let location = match validated_dll_path(dll_path, target_is_64) {
            Ok(path) => path,
            Err(error) => {
                eprintln!("cannot prepare DLL for injection: {error}");
                CloseHandle(process);
                return false;
            }
        };
        if already_injected(process, &location) {
            println!("already mapped; reusing the resident instance without a new reference");
            CloseHandle(process);
            return true;
        }
        let result = if launcher_is_64 == target_is_64 {
            safe_inject(process, &location)
        } else if !launcher_is_64 && target_is_64 {
            eprintln!(
                "cross-bitness injection from an x86 launcher into an x64 target is unsupported"
            );
            false
        } else {
            yapi_inject(process, &location, target_is_64)
        };
        CloseHandle(process);
        result
    }
}

const PERMISSIVE_SDDL: &str = "D:(A;;GA;;;WD)S:(ML;;NW;;;LW)";

unsafe fn permissive_sa() -> Option<windows_sys::Win32::Security::SECURITY_ATTRIBUTES> {
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
        wide(PERMISSIVE_SDDL).as_ptr(),
        1,
        &raw mut sd,
        std::ptr::null_mut(),
    );
    if ok == 0 || sd.is_null() {
        return None;
    }
    Some(windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    })
}

unsafe fn create_server_pipe(
    name: &[u16],
    inbound: bool,
    sa: *const SECURITY_ATTRIBUTES,
) -> HANDLE {
    let access = if inbound {
        PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE
    };
    CreateNamedPipeW(
        name.as_ptr(),
        access,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        1,
        PIPE_BUFFER_SIZE as u32,
        PIPE_BUFFER_SIZE as u32,
        0,
        sa.cast_mut(),
    )
}

unsafe fn connect_blocking(pipe: SendHandle) -> bool {
    if ConnectNamedPipe(pipe.0, std::ptr::null_mut()) != 0 {
        return true;
    }
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    err == ERROR_PIPE_CONNECTED as i32
}

struct Pipes {
    host_pipe: HANDLE,
    hook_pipe: HANDLE,
}

unsafe impl Send for Pipes {}
unsafe impl Sync for Pipes {}

impl Pipes {
    unsafe fn read_message(&self) -> Option<Vec<u8>> {
        let mut buffer = [0u8; PIPE_BUFFER_SIZE];
        let mut read = 0u32;
        let ok = ReadFile(
            self.hook_pipe,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &raw mut read,
            std::ptr::null_mut(),
        );
        if ok == 0 || read == 0 {
            return None;
        }
        Some(buffer[..read as usize].to_vec())
    }

    unsafe fn write_message(&self, bytes: &[u8]) -> bool {
        let Ok(length) = u32::try_from(bytes.len()) else {
            return false;
        };
        let mut written = 0u32;
        WriteFile(
            self.host_pipe,
            bytes.as_ptr(),
            length,
            &raw mut written,
            std::ptr::null_mut(),
        ) != 0
            && written == length
    }
}

fn start_host(pid: u32) -> Option<Arc<Pipes>> {
    unsafe {
        let sa = match permissive_sa() {
            Some(sa) => sa,
            None => {
                eprintln!("failed to build permissive security descriptor; falling back");
                windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>(
                    ) as u32,
                    lpSecurityDescriptor: std::ptr::null_mut(),
                    bInheritHandle: 0,
                }
            }
        };
        let sa_ptr = &raw const sa;

        let event_name = wide(&format!("LUNA_PIPE_AVAILABLE{pid}"));
        let event = CreateEventW(sa_ptr, 0, 0, event_name.as_ptr());
        if event.is_null() {
            eprintln!("{}", win_err("CreateEventW"));
            return None;
        }
        let host_name = wide(&format!(r"\\.\pipe\LUNA_HOST{pid}"));
        let hook_name = wide(&format!(r"\\.\pipe\LUNA_HOOK{pid}"));
        let host_pipe = create_server_pipe(&host_name, false, sa_ptr);
        let hook_pipe = create_server_pipe(&hook_name, true, sa_ptr);
        if host_pipe == INVALID_HANDLE_VALUE || hook_pipe == INVALID_HANDLE_VALUE {
            eprintln!("{}", win_err("CreateNamedPipeW"));
            return None;
        }

        let pending_host = Arc::new((Mutex::new(false), Condvar::new()));
        let pending_hook = Arc::new((Mutex::new(false), Condvar::new()));
        std::thread::spawn({
            let pending = pending_host.clone();
            let pipe = SendHandle(host_pipe);
            move || {
                let ok = connect_blocking(pipe);
                let (lock, cv) = &*pending;
                *lock.lock().unwrap() = ok;
                cv.notify_all();
            }
        });
        std::thread::spawn({
            let pending = pending_hook.clone();
            let pipe = SendHandle(hook_pipe);
            move || {
                let ok = connect_blocking(pipe);
                let (lock, cv) = &*pending;
                *lock.lock().unwrap() = ok;
                cv.notify_all();
            }
        });

        let wait_connected = |pending: &Arc<(Mutex<bool>, Condvar)>| -> bool {
            let (lock, cv) = &**pending;
            let guard = lock.lock().unwrap();
            let (guard, _timeout) = cv
                .wait_timeout_while(guard, Duration::from_secs(20), |done| !*done)
                .unwrap();
            *guard
        };
        let stop_signaler = Arc::new(AtomicBool::new(false));
        let stop = stop_signaler.clone();
        let event_handle = SendHandle(event);
        std::thread::spawn(move || {
            fn run(handle: SendHandle, stop: Arc<AtomicBool>) {
                while !stop.load(Ordering::Relaxed) {
                    unsafe { SetEvent(handle.0) };
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
            run(event_handle, stop)
        });
        let host_ok = wait_connected(&pending_host);
        let hook_ok = wait_connected(&pending_hook);
        stop_signaler.store(true, Ordering::Relaxed);
        if !host_ok || !hook_ok {
            eprintln!("hook never connected to the pipes (host={host_ok} hook={hook_ok})");
            return None;
        }
        println!("pipes connected");
        Some(Arc::new(Pipes {
            host_pipe,
            hook_pipe,
        }))
    }
}

unsafe fn handshake(pipes: &Pipes) -> bool {
    let Some(version) = pipes.read_message() else {
        eprintln!("no version message");
        return false;
    };
    if version.len() != VERSION_WIRE_SIZE {
        eprintln!("bad version message length {}", version.len());
        return false;
    }
    let Some(guid) = pipes.read_message() else {
        eprintln!("no guid message");
        return false;
    };
    if guid != COMPATIBLE_SIG_BYTES {
        eprintln!("compatible_sig mismatch: {guid:02x?}");
        return false;
    }
    let Some(cwd_len_msg) = pipes.read_message() else {
        eprintln!("no cwd length message");
        return false;
    };
    if cwd_len_msg.len() != 4 {
        eprintln!("bad cwd length message");
        return false;
    }
    let cwd_units = u32::from_le_bytes(cwd_len_msg.try_into().unwrap()) as usize;
    if cwd_units > 1024 {
        eprintln!("bad cwd length {cwd_units}");
        return false;
    }
    let Some(cwd_bytes) = cwd_units.checked_mul(2) else {
        eprintln!("cwd length overflow");
        return false;
    };
    let bytes = if cwd_bytes == 0 {
        Vec::new()
    } else {
        let Some(bytes) = pipes.read_message() else {
            eprintln!("no cwd message");
            return false;
        };
        bytes
    };
    if bytes.len() != cwd_bytes {
        eprintln!(
            "bad cwd message length {} (expected {cwd_bytes})",
            bytes.len()
        );
        return false;
    }
    let cwd_wide: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let cwd = String::from_utf16_lossy(&cwd_wide);
    println!("handshake: dll cwd = {cwd:?}");

    let cwd_path = PathBuf::from(OsString::from_wide(&cwd_wide));
    if !send_check_files(pipes, &cwd_path) {
        return false;
    }

    loop {
        let Some(frame) = pipes.read_message() else {
            eprintln!("no PreparedOK frame");
            return false;
        };
        let Some((id, args)) = parse_rpc_args(&frame) else {
            eprintln!("malformed handshake RPC frame");
            return false;
        };
        match id {
            rpc_id::REQUEST_I18N if args.len() == 2 && args[0].len() == 4 => {
                let response =
                    lunahook_rs::protocol::rpc_frame(rpc_id::RESPOND_I18N, &[args[0], args[1]]);
                if response.is_none_or(|response| !pipes.write_message(&response)) {
                    eprintln!("failed to send i18n response");
                    return false;
                }
            }
            rpc_id::NOTIFY_PREPARED_OK if args.is_empty() => break,
            _ => {
                eprintln!("expected NOTIFY_PREPARED_OK, got id {id}");
                return false;
            }
        }
    }
    println!("handshake complete (PreparedOK)");
    true
}

fn parse_rpc_args(frame: &[u8]) -> Option<(u32, Vec<&[u8]>)> {
    let header_size = std::mem::size_of::<RpcHeader>();
    if frame.len() < header_size || frame.len() > PIPE_BUFFER_SIZE {
        return None;
    }

    let id = u32::from_le_bytes(frame[..4].try_into().ok()?);
    let payload_size = u32::from_le_bytes(frame[4..8].try_into().ok()?) as usize;
    let payload_end = header_size.checked_add(payload_size)?;
    if payload_end != frame.len() {
        return None;
    }

    let payload = &frame[header_size..payload_end];
    let mut args = Vec::new();
    let mut cursor = 0usize;
    while cursor < payload.len() {
        let length_end = cursor.checked_add(std::mem::size_of::<u32>())?;
        if length_end > payload.len() {
            return None;
        }
        let length = u32::from_le_bytes(payload[cursor..length_end].try_into().ok()?) as usize;
        let value_end = length_end.checked_add(length)?;
        if value_end > payload.len() {
            return None;
        }
        args.push(&payload[length_end..value_end]);
        cursor = value_end;
    }
    Some((id, args))
}

fn send_check_files(pipes: &Pipes, cwd: &Path) -> bool {
    let files = collect_check_files(cwd);
    for units in &files {
        let Ok(size) = i32::try_from(units.len()) else {
            continue;
        };
        if !unsafe { pipes.write_message(&size.to_le_bytes()) } {
            eprintln!("failed to send file-list length");
            return false;
        }
        let bytes: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        if !unsafe { pipes.write_message(&bytes) } {
            eprintln!("failed to send file-list entry");
            return false;
        }
    }
    if !unsafe { pipes.write_message(&(-1i32).to_le_bytes()) } {
        eprintln!("failed to send file-list sentinel");
        return false;
    }
    println!("handshake: sent {} file evidence entries", files.len());
    true
}

fn collect_check_files(cwd: &Path) -> Vec<Vec<u16>> {
    let mut files = Vec::new();
    let mut total_units = 0usize;
    let mut visited = 0usize;
    let Ok(entries) = fs::read_dir(cwd) else {
        return files;
    };
    for entry in entries {
        if visited == MAX_CHECK_DIRECTORY_ENTRIES {
            break;
        }
        visited += 1;
        let Ok(entry) = entry else { continue };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let relative = PathBuf::from(entry.file_name());
        if !append_check_file(&mut files, &mut total_units, &relative) {
            break;
        }
        if !file_type.is_dir() {
            continue;
        }
        let Ok(children) = fs::read_dir(entry.path()) else {
            continue;
        };
        for child in children {
            if visited == MAX_CHECK_DIRECTORY_ENTRIES {
                return files;
            }
            visited += 1;
            let Ok(child) = child else { continue };
            if !append_check_file(
                &mut files,
                &mut total_units,
                &relative.join(child.file_name()),
            ) {
                return files;
            }
        }
    }
    files
}

fn append_check_file(files: &mut Vec<Vec<u16>>, total_units: &mut usize, path: &Path) -> bool {
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    if units.is_empty() || units.len() > MAX_CHECK_FILE_UNITS {
        return true;
    }
    let Some(next_total) = total_units.checked_add(units.len()) else {
        return false;
    };
    if files.len() == MAX_CHECK_FILES || next_total > MAX_CHECK_FILE_TOTAL_UNITS {
        return false;
    }
    *total_units = next_total;
    files.push(units);
    true
}

#[derive(Clone, Debug)]
struct FoundHook {
    hp: RawHookParam,
    text: String,
}

struct SharedState {
    found: Mutex<Vec<FoundHook>>,
    search_completion: SearchCompletion,
    hijack_outcome: HijackOutcome,
    removed_hooks: RemovedHooks,
}

impl SharedState {
    fn new() -> Self {
        Self {
            found: Mutex::new(Vec::new()),
            search_completion: SearchCompletion::default(),
            hijack_outcome: HijackOutcome::default(),
            removed_hooks: RemovedHooks::default(),
        }
    }
}

#[derive(Default)]
struct RemovedHooks {
    addresses: Mutex<HashSet<u64>>,
    changed: Condvar,
}

impl RemovedHooks {
    fn observe(&self, address: u64) {
        self.addresses.lock().unwrap().insert(address);
        self.changed.notify_all();
    }

    fn wait(&self, address: u64, timeout: Duration) -> bool {
        let addresses = self.addresses.lock().unwrap();
        if addresses.contains(&address) {
            return true;
        }
        let (addresses, _) = self
            .changed
            .wait_timeout_while(addresses, timeout, |items| !items.contains(&address))
            .unwrap();
        addresses.contains(&address)
    }
}

#[derive(Default)]
struct HijackOutcome {
    state: Mutex<HijackState>,
    changed: Condvar,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum HijackState {
    #[default]
    Pending,

    Attached,

    Fallback,
}

impl HijackOutcome {
    const ATTACHED_MARKER: &'static str = "attach success: ";
    const FALLBACK_MARKER: &'static str = "no engine matched; GDI/PC fallback hooks installed";

    fn observe_log(&self, message: &str) {
        let observed = if message.contains(Self::ATTACHED_MARKER) {
            HijackState::Attached
        } else if message.contains(Self::FALLBACK_MARKER) {
            HijackState::Fallback
        } else {
            return;
        };
        let mut state = self.state.lock().unwrap();
        if *state == HijackState::Pending {
            *state = observed;
        }
        self.changed.notify_all();
    }

    fn wait(&self, timeout: Duration) -> HijackState {
        let state = self.state.lock().unwrap();
        if *state != HijackState::Pending {
            return *state;
        }
        let (state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |state| *state == HijackState::Pending)
            .unwrap();
        *state
    }
}

struct SearchCompletion {
    state: Mutex<SearchState>,
    changed: Condvar,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum SearchState {
    #[default]
    Pending,
    Complete,
    Disconnected,
}

impl Default for SearchCompletion {
    fn default() -> Self {
        Self {
            state: Mutex::new(SearchState::Pending),
            changed: Condvar::new(),
        }
    }
}

impl SearchCompletion {
    fn observe_log(&self, message: &str) {
        if !message.starts_with("FIND_HOOK: report complete") {
            return;
        }
        *self.state.lock().unwrap() = SearchState::Complete;
        self.changed.notify_all();
    }

    fn observe_disconnect(&self) {
        let mut state = self.state.lock().unwrap();
        if *state == SearchState::Pending {
            *state = SearchState::Disconnected;
        }
        self.changed.notify_all();
    }

    fn wait(&self, timeout: Duration) -> SearchState {
        let state = self.state.lock().unwrap();
        if *state != SearchState::Pending {
            return *state;
        }
        let (state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |state| *state == SearchState::Pending)
            .unwrap();
        *state
    }
}

static TEXT_LINES: AtomicU64 = AtomicU64::new(0);

static ELAPSED_ORIGIN: std::sync::LazyLock<std::time::Instant> =
    std::sync::LazyLock::new(std::time::Instant::now);

fn elapsed_ms() -> u128 {
    ELAPSED_ORIGIN.elapsed().as_millis()
}

static HOOK_NAMES: Mutex<Option<HashMap<u64, String>>> = Mutex::new(None);

fn is_noise_hook(name: &str) -> bool {
    const NOISE: &[&str] = &[
        "GetTextExtent",
        "GetCharWidth",
        "GetCharABCWidths",
        "GetCharacterPlacement",
        "GetGlyphIndices",
        "MultiByteToWideChar",
        "WideCharToMultiByte",
        "GetStringType",
        "FoldString",
        "lstrlen",
        "lstrcpy",
        "lstrcpyn",
        "wvsprintf",
        "SysAllocString",
        "CharNext",
        "CharPrev",
        "GetTabbedTextExtent",
    ];
    NOISE.iter().any(|n| name.contains(n))
}

static OUT_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);
static LAST_LINE: Mutex<Option<TextLineKey>> = Mutex::new(None);

type TextLineKey = (u64, u64, u64, String);

fn trim_text_line(line: &str) -> &str {
    line.trim_matches(|ch: char| ch.is_ascii_whitespace())
}

fn note_repeated_line(last: &mut Option<TextLineKey>, key: TextLineKey) -> bool {
    let repeated = last.as_ref() == Some(&key) && key.3.chars().nth(1).is_some();
    *last = Some(key);
    repeated
}

const DEFAULT_FLUSH_MS: u64 = 100;
const MAX_BUFFER_CHARS: usize = 3000;
const FLUSH_TICK: Duration = Duration::from_millis(10);

static FLUSH_DELAY_MS: AtomicU64 = AtomicU64::new(DEFAULT_FLUSH_MS);

fn flush_delay() -> Duration {
    Duration::from_millis(FLUSH_DELAY_MS.load(Ordering::Relaxed))
}

fn buffering_enabled() -> bool {
    FLUSH_DELAY_MS.load(Ordering::Relaxed) != 0
}

type TextThreadKey = (u64, u64, u64);

struct TextThreadBuffer {
    hook_type: u64,
    lead_byte: Option<u8>,
    decoded: String,
}

struct TextThreads {
    threads: Vec<(TextThreadKey, TextThreadBuffer)>,
    last_push: Option<Instant>,
}

static TEXT_THREADS: Mutex<TextThreads> = Mutex::new(TextThreads {
    threads: Vec::new(),
    last_push: None,
});

fn is_ansi_codec(hook_type: u64) -> bool {
    let wide = HookType::CODEC_UTF8
        .union(HookType::CODEC_UTF16)
        .union(HookType::CODEC_UTF32)
        .union(HookType::CSHARP_STRING);
    hook_type & wide.bits() == 0
}

fn dbcs_lead_byte(codepage: u32, byte: u8) -> bool {
    unsafe { IsDBCSLeadByteEx(codepage, byte) != 0 }
}

fn pushes_a_whole_sentence(hook_type: u64) -> bool {
    if hook_type & HookType::USING_CHAR.bits() != 0 {
        return false;
    }
    hook_type & (HookType::USING_STRING | HookType::FULL_STRING).bits() != 0
}

impl TextThreads {
    fn push(&mut self, key: TextThreadKey, hook_type: u64, codepage: u32, payload: &[u8]) {
        let index = match self.threads.iter().position(|(other, _)| *other == key) {
            Some(index) => index,
            None => {
                self.threads.push((
                    key,
                    TextThreadBuffer {
                        hook_type,
                        lead_byte: None,
                        decoded: String::new(),
                    },
                ));
                self.threads.len() - 1
            }
        };
        let buffer = &mut self.threads[index].1;
        buffer.hook_type = hook_type;

        let pair;
        let bytes: &[u8] = if payload.len() == 1 && is_ansi_codec(hook_type) {
            match buffer.lead_byte.take() {
                Some(lead) => {
                    pair = [lead, payload[0]];
                    &pair
                }
                None if dbcs_lead_byte(effective_codepage(codepage), payload[0]) => {
                    buffer.lead_byte = Some(payload[0]);
                    &[]
                }
                None => payload,
            }
        } else {
            payload
        };

        if !bytes.is_empty() {
            let text = decode_payload(hook_type, codepage, bytes);
            buffer.decoded.push_str(&text);
            if pushes_a_whole_sentence(hook_type) && text.encode_utf16().nth(1).is_some() {
                buffer.decoded.push('\n');
            }
        }
        self.last_push = Some(Instant::now());
    }

    fn take_due(&mut self, force: bool) -> Vec<(TextThreadKey, u64, String)> {
        let expired = force
            || self
                .last_push
                .is_some_and(|last| last.elapsed() > flush_delay());
        let mut due = Vec::new();
        for (key, buffer) in &mut self.threads {
            if buffer.decoded.is_empty() {
                continue;
            }
            if !expired && buffer.decoded.chars().count() <= MAX_BUFFER_CHARS {
                continue;
            }
            due.push((*key, buffer.hook_type, std::mem::take(&mut buffer.decoded)));
        }
        if expired {
            self.last_push = None;
        }
        due
    }
}

fn flush_text_threads(force: bool) {
    let due = TEXT_THREADS.lock().unwrap().take_due(force);
    for (key, hook_type, sentence) in due {
        emit_text(key, hook_type, &sentence);
    }
}

fn emit_text(key: TextThreadKey, hook_type: u64, text: &str) {
    let (hook_addr, thread_ctx, thread_ctx2) = key;
    let text = text.replace('\0', "");
    for line in text.split('\n') {
        let trimmed = trim_text_line(line);
        if trimmed.is_empty() {
            continue;
        }

        {
            let mut last = LAST_LINE.lock().unwrap();
            let key = (hook_addr, thread_ctx, thread_ctx2, trimmed.to_string());
            if note_repeated_line(&mut last, key) {
                continue;
            }
        }
        TEXT_LINES.fetch_add(1, Ordering::Relaxed);
        let at = elapsed_ms();
        println!(
            "[{at:>7}ms] [text @{hook_addr:x} t={hook_type:x} ctx={thread_ctx:x} ctx2={thread_ctx2:x}]{trimmed}"
        );
        write_out(trimmed);
    }
}

fn write_out(line: &str) {
    let mut guard = OUT_FILE.lock().unwrap();
    if let Some(file) = guard.as_mut() {
        use std::io::Write;
        let _ = file.write_all(line.as_bytes());
        let _ = file.write_all(b"\n");
        let _ = file.flush();
    }
}

fn parse_args_cursor(mut payload: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while payload.len() >= 4 {
        let len = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
        payload = &payload[4..];
        if payload.len() < len {
            break;
        }
        out.push(&payload[..len]);
        payload = &payload[len..];
    }
    out
}

fn raw_hp_from_image(image: &[u8]) -> Option<RawHookParam> {
    use std::mem::offset_of;
    if image.len() < std::mem::size_of::<RawHookParam>() {
        return None;
    }
    let rd_u64 = |off| u64::from_le_bytes(image[off..off + 8].try_into().unwrap());
    let rd_i32 = |off| i32::from_le_bytes(image[off..off + 4].try_into().unwrap());
    let rd_u32 = |off| u32::from_le_bytes(image[off..off + 4].try_into().unwrap());
    Some(RawHookParam {
        address: rd_u64(offset_of!(RawHookParam, address)),
        offset: rd_i32(offset_of!(RawHookParam, offset)),
        index: rd_i32(offset_of!(RawHookParam, index)),
        split: rd_i32(offset_of!(RawHookParam, split)),
        split_index: rd_i32(offset_of!(RawHookParam, split_index)),
        module: image[offset_of!(RawHookParam, module)..]
            .as_chunks::<2>()
            .0
            .iter()
            .take(120)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<u16>>()
            .try_into()
            .ok()?,
        function: image[offset_of!(RawHookParam, function)..][..120]
            .try_into()
            .ok()?,
        hook_type: rd_u64(offset_of!(RawHookParam, hook_type)),
        codepage: rd_u32(offset_of!(RawHookParam, codepage)),
        length_offset: i16::from_le_bytes(
            image[offset_of!(RawHookParam, length_offset)..][..2]
                .try_into()
                .unwrap(),
        ),
        padding: rd_u64(offset_of!(RawHookParam, padding)),
        user_value: rd_u64(offset_of!(RawHookParam, user_value)),
        text_fun: rd_u64(offset_of!(RawHookParam, text_fun)),
        filter_fun: rd_u64(offset_of!(RawHookParam, filter_fun)),
        embed_fun: rd_u64(offset_of!(RawHookParam, embed_fun)),
        embed_hook_font: rd_u64(offset_of!(RawHookParam, embed_hook_font)),
        line_separator: rd_u64(offset_of!(RawHookParam, line_separator)),
        name: image[offset_of!(RawHookParam, name)..][..60]
            .try_into()
            .ok()?,
        hookcode: image[offset_of!(RawHookParam, hookcode)..]
            .as_chunks::<2>()
            .0
            .iter()
            .take(500)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<u16>>()
            .try_into()
            .ok()?,
        detected_codepage: rd_u32(offset_of!(RawHookParam, detected_codepage)),
        emu_addr: rd_u32(offset_of!(RawHookParam, emu_addr)),
        jittype: lunahook_rs::params::JitType::PC,
    })
}

const HOOK_SEARCH_LENGTH: usize = 12;

const HIJACK_WAIT_MS: u64 = 15_000;

fn decode_found_candidates(hp: &RawHookParam, blob: &[u8]) -> Vec<FoundHook> {
    let mut candidates = Vec::new();
    let wide = utf16_to_string(blob);
    if wide.encode_utf16().count() > HOOK_SEARCH_LENGTH {
        candidates.push(FoundHook {
            hp: *hp,
            text: wide,
        });
    }

    let flags = HookType::from_bits_truncate(hp.hook_type);
    if flags.contains(HookType::CSHARP_STRING) {
        return candidates;
    }

    let end = blob
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(blob.len());
    let bytes = &blob[..end];
    for codepage in [hp.codepage, CP_UTF8] {
        let candidate_codepage = if codepage == 0 {
            ansi_codepage()
        } else {
            codepage
        };
        let Some(text) = codepage_to_string(candidate_codepage, bytes) else {
            continue;
        };
        if text.encode_utf16().count() <= HOOK_SEARCH_LENGTH {
            continue;
        }
        let mut decoded_hp = *hp;
        decoded_hp.hook_type &= !HookType::CODEC_UTF16.bits();
        decoded_hp.codepage = codepage;
        if candidates.iter().any(|candidate| {
            candidate.text == text
                && candidate.hp.hook_type == decoded_hp.hook_type
                && candidate.hp.codepage == decoded_hp.codepage
        }) {
            continue;
        }
        candidates.push(FoundHook {
            hp: decoded_hp,
            text,
        });
    }
    candidates
}

fn handle_frame(shared: &SharedState, modules: &TargetModules, msg: &[u8]) {
    if msg.len() < 8 {
        return;
    }
    let id = u32::from_le_bytes(msg[..4].try_into().unwrap());
    let psize = u32::from_le_bytes(msg[4..8].try_into().unwrap()) as usize;
    let payload = &msg[8..(8 + psize).min(msg.len())];
    let args = parse_args_cursor(payload);
    match id {
        rpc_id::NOTIFY_TEXT => {
            let kind = args.first().and_then(|a| a.first().copied()).unwrap_or(0);
            let text = args
                .get(2)
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .unwrap_or_default();
            println!("[dll:{kind}] {text}");
            shared.search_completion.observe_log(&text);
            shared.hijack_outcome.observe_log(&text);
        }
        rpc_id::NOTIFY_TEXT_W => {
            let kind = args.first().and_then(|a| a.first().copied()).unwrap_or(0);
            let text = args.get(1).map(|a| utf16_to_string(a)).unwrap_or_default();
            println!("[dll:{kind}] {text}");
            shared.search_completion.observe_log(&text);
            shared.hijack_outcome.observe_log(&text);
        }
        rpc_id::NOTIFY_HOOK_FOUND => {
            if let (Some(hp_image), Some(blob)) = (args.first(), args.get(1))
                && let Some(hp) = raw_hp_from_image(hp_image)
            {
                for found in decode_found_candidates(&hp, blob) {
                    let code = hookcode::generate(&found.hp, modules);
                    let printable = found.text.replace('\n', "\\n");
                    let encoding = if found.hp.hook_type & HookType::CODEC_UTF16.bits() != 0 {
                        "utf16".to_string()
                    } else if found.hp.codepage == CP_UTF8 {
                        "utf8".to_string()
                    } else {
                        format!("cp{}", found.hp.codepage)
                    };
                    println!(
                        "[found:{encoding}] {code}  addr={:#x} text=\"{printable}\"",
                        found.hp.address
                    );
                    shared.found.lock().unwrap().push(found);
                }
            }
        }
        rpc_id::NOTIFY_HOOK_INSERTING => {
            let addr = args
                .first()
                .copied()
                .map(|a| u64::from_le_bytes(a.try_into().unwrap()))
                .unwrap_or(0);
            let code = args.get(1).map(|a| utf16_to_string(a)).unwrap_or_default();
            println!("[inserting] {code} @ {addr:#x}");

            if let Some(func) = code.rsplit(':').next() {
                let func = func.trim_end_matches('*');
                HOOK_NAMES
                    .lock()
                    .unwrap()
                    .get_or_insert_with(HashMap::new)
                    .insert(addr, func.to_string());
            }
        }
        rpc_id::NOTIFY_HOOK_REMOVED => {
            if let Some(arg) = args.first()
                && let Ok(bytes) = <[u8; 8]>::try_from(*arg)
            {
                let address = u64::from_le_bytes(bytes);
                println!("[removed] {address:#x}");
                shared.removed_hooks.observe(address);
            }
        }
        rpc_id::OUTPUT_TEXT => {
            if let Some(blob) = args.first() {
                decode_output_text(blob);
            }
        }
        _ => {}
    }
}

fn decode_output_text(blob: &[u8]) {
    const TP_LEN: usize = std::mem::size_of::<ThreadParam>();
    const HEADER_LEN: usize = TP_LEN + std::mem::size_of::<RawHookParam>() + 8;
    if blob.len() <= HEADER_LEN {
        return;
    }
    let payload = &blob[HEADER_LEN..];
    let hp_base = TP_LEN;
    let kind_off = std::mem::offset_of!(TextOutputHeader, kind);
    let hook_type = if kind_off + 8 <= blob.len() {
        u64::from_le_bytes(blob[kind_off..kind_off + 8].try_into().unwrap())
    } else {
        0
    };
    let codepage_off = hp_base + std::mem::offset_of!(RawHookParam, codepage);
    let codepage = if codepage_off + 4 <= blob.len() {
        u32::from_le_bytes(blob[codepage_off..codepage_off + 4].try_into().unwrap())
    } else {
        0
    };

    let addr_off = std::mem::offset_of!(ThreadParam, addr);
    let hook_addr = u64::from_le_bytes(blob[addr_off..addr_off + 8].try_into().unwrap());
    let ctx_off = std::mem::offset_of!(ThreadParam, ctx);
    let thread_ctx = if ctx_off + 8 <= blob.len() {
        u64::from_le_bytes(blob[ctx_off..ctx_off + 8].try_into().unwrap())
    } else {
        0
    };
    let ctx2_off = std::mem::offset_of!(ThreadParam, ctx2);
    let thread_ctx2 = if ctx2_off + 8 <= blob.len() {
        u64::from_le_bytes(blob[ctx2_off..ctx2_off + 8].try_into().unwrap())
    } else {
        0
    };
    if let Some(name) = HOOK_NAMES
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|map| map.get(&hook_addr))
        && is_noise_hook(name)
    {
        return;
    }

    let key = (hook_addr, thread_ctx, thread_ctx2);
    if buffering_enabled() {
        TEXT_THREADS
            .lock()
            .unwrap()
            .push(key, hook_type, codepage, payload);
    } else {
        emit_text(
            key,
            hook_type,
            &decode_payload(hook_type, codepage, payload),
        );
    }
}

struct TargetModules {
    pid: u32,
    snapshot: Mutex<Vec<(usize, usize, String)>>,
    main: Mutex<String>,
}

impl TargetModules {
    fn new(pid: u32) -> Option<Self> {
        let modules = Self {
            pid,
            snapshot: Mutex::new(Vec::new()),
            main: Mutex::new(String::new()),
        };
        modules.refresh();
        Some(modules)
    }

    fn main_module(&self) -> String {
        self.main.lock().unwrap().clone()
    }

    fn refresh(&self) {
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, self.pid);
            if process.is_null() {
                return;
            }
            let mut needed = 0u32;
            let mut handles = [std::ptr::null_mut(); 1024];
            if EnumProcessModules(
                process,
                handles.as_mut_ptr(),
                (handles.len() * std::mem::size_of::<HANDLE>()) as u32,
                &raw mut needed,
            ) == 0
            {
                CloseHandle(process);
                return;
            }
            let count = (needed as usize / std::mem::size_of::<HANDLE>()).min(handles.len());
            let mut list = Vec::new();
            let mut main = String::new();
            for (index, &module) in handles[..count].iter().enumerate() {
                let mut info: MODULEINFO = std::mem::zeroed();
                if GetModuleInformation(
                    process,
                    module,
                    &raw mut info,
                    std::mem::size_of::<MODULEINFO>() as u32,
                ) == 0
                {
                    continue;
                }
                let mut name_buf = [0u16; 260];
                let len = GetModuleBaseNameW(process, module, name_buf.as_mut_ptr(), 260);
                let name = String::from_utf16_lossy(&name_buf[..len.max(1) as usize]);
                if index == 0 {
                    main = name.clone();
                }
                list.push((
                    info.lpBaseOfDll as usize,
                    info.SizeOfImage as usize,
                    name.to_ascii_lowercase(),
                ));
            }
            CloseHandle(process);
            list.sort_by_key(|(base, _, _)| *base);
            *self.snapshot.lock().unwrap() = list;
            if !main.is_empty() {
                *self.main.lock().unwrap() = main;
            }
        }
    }

    fn module_base(&self, name: &str) -> Option<usize> {
        let wanted = name.to_ascii_lowercase();
        self.snapshot
            .lock()
            .unwrap()
            .iter()
            .find(|(_, _, module)| module == &wanted)
            .map(|(base, _, _)| *base)
    }
}

impl AddressToModule for TargetModules {
    fn module_of(&self, address: usize) -> Option<(String, usize)> {
        let list = self.snapshot.lock().unwrap();
        let best = list
            .iter()
            .rfind(|(base, size, _)| address >= *base && address < base + size)?;
        Some((best.2.clone(), best.0))
    }
}

fn parse_hook_code(code: &str) -> Result<RawHookParam, String> {
    let units: Vec<u16> = code.encode_utf16().collect();
    hookcode::parse(&units).ok_or_else(|| format!("invalid hook code: {code}"))
}

fn removal_address(spec: &str, modules: &TargetModules) -> Result<u64, String> {
    let numeric = spec.strip_prefix("0x").or_else(|| spec.strip_prefix("0X"));
    if let Some(hex) = numeric
        && let Ok(address) = u64::from_str_radix(hex, 16)
    {
        return Ok(address);
    }
    if !spec.is_empty()
        && spec.bytes().all(|byte| byte.is_ascii_hexdigit())
        && let Ok(address) = u64::from_str_radix(spec, 16)
    {
        return Ok(address);
    }

    let tail = spec
        .rsplit_once('@')
        .map(|(_, tail)| tail)
        .ok_or_else(|| format!("invalid hook code or address: {spec}"))?;
    let mut fields = tail.split(':');
    let offset_text = fields.next().unwrap_or_default();
    let offset = u64::from_str_radix(offset_text, 16)
        .map_err(|_| format!("invalid hook address: {offset_text}"))?;
    let Some(module) = fields.next() else {
        return Ok(offset);
    };
    if fields.next().is_some() {
        return Err("function-relative hook removal is not supported".to_string());
    }
    let base = modules
        .module_base(module)
        .ok_or_else(|| format!("target module not found: {module}"))?;
    Ok((base as u64).wrapping_add(offset))
}

fn build_search_param(
    search_ms: u32,
    boundary_module: &str,
    search_span: u64,
    search_from: u64,
) -> SearchParam {
    let mut sp = SearchParam::default();
    sp.pattern[..3].copy_from_slice(&[0x55, 0x8b, 0xec]);
    sp.length = 3;
    sp.offset = 0;
    sp.address_method = 0;
    sp.search_method = 0;
    sp.search_time_ms = search_ms as i32;
    sp.max_records = 100_000;
    sp.codepage = 932;

    if search_span == 0 {
        sp.min_address = 0x1_0000;
        sp.max_address = u64::MAX;
    } else {
        sp.address_method = 1;
        sp.min_address = search_from;
        sp.max_address = search_span;
    }
    let boundary: Vec<u16> = boundary_module
        .encode_utf16()
        .take(sp.boundary_module.len() - 1)
        .collect();
    sp.boundary_module[..boundary.len()].copy_from_slice(&boundary);
    sp
}

fn struct_bytes<T>(value: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts(value as *const T as *const u8, std::mem::size_of::<T>()) }
}

fn score_found(found: &FoundHook) -> (u8, usize, usize, std::cmp::Reverse<usize>) {
    let text = found.text.trim();
    let mut kana = 0usize;
    let mut cjk = 0usize;
    let mut bad = 0usize;
    let mut length = 0usize;
    for ch in text.chars() {
        if ch.is_whitespace() {
            continue;
        }
        length += 1;
        if ('\u{3041}'..='\u{3096}').contains(&ch) || ('\u{30a1}'..='\u{30fa}').contains(&ch) {
            kana += 1;
        } else if ('\u{3400}'..='\u{4dbf}').contains(&ch) || ('\u{4e00}'..='\u{9fff}').contains(&ch)
        {
            cjk += 1;
        } else if ch == '\u{fffd}'
            || ch.is_control()
            || ('\u{e000}'..='\u{f8ff}').contains(&ch)
            || (!ch.is_ascii()
                && !matches!(
                    ch,
                    '、' | '。'
                        | '！'
                        | '？'
                        | '「'
                        | '」'
                        | '『'
                        | '』'
                        | '（'
                        | '）'
                        | '…'
                        | '・'
                        | '〜'
                        | 'ー'
                ))
        {
            bad += 1;
        }
    }

    let clean = length > 0 && bad.saturating_mul(10) <= length;
    let kana_ratio = kana.saturating_mul(1_000) / length.max(1);
    let class = if clean && kana >= 2 && kana_ratio >= 150 {
        3
    } else if clean && kana >= 1 && kana_ratio >= 100 {
        2
    } else if clean && cjk >= 2 {
        1
    } else {
        0
    };
    (class, kana_ratio, kana + cjk, std::cmp::Reverse(bad))
}

fn choose_found_candidates(mut found: Vec<FoundHook>, limit: usize) -> Vec<FoundHook> {
    found.sort_by(|a, b| {
        score_found(b)
            .cmp(&score_found(a))
            .then_with(|| a.hp.address.cmp(&b.hp.address))
            .then_with(|| a.hp.offset.cmp(&b.hp.offset))
            .then_with(|| a.hp.codepage.cmp(&b.hp.codepage))
    });
    found.retain(|candidate| score_found(candidate).0 >= 3);
    let mut addresses = HashSet::new();
    found.retain(|candidate| addresses.insert(candidate.hp.address));
    found.truncate(limit);
    found
}

fn main() {
    let args = parse_args();
    if !args.log.is_empty() {
        match std::fs::File::create(&args.log) {
            Ok(file) => {
                *LOG_FILE.lock().unwrap() = Some(file);
                println!("saving full log to {}", args.log);
            }
            Err(error) => eprintln!("cannot open log file: {error}"),
        }
    }
    if !args.out.is_empty() {
        match std::fs::File::create(&args.out) {
            Ok(file) => {
                *OUT_FILE.lock().unwrap() = Some(file);
                println!("capturing text to {}", args.out);
            }
            Err(e) => eprintln!("cannot open out file: {e}"),
        }
    }
    if args.codepage != 0 {
        FORCED_CODEPAGE.store(u64::from(args.codepage), Ordering::Relaxed);
        println!("decoding ANSI text with codepage {}", args.codepage);
    }
    FLUSH_DELAY_MS.store(args.flush_ms, Ordering::Relaxed);
    if args.flush_ms == 0 {
        println!("text threads disabled; every hook message becomes one line");
    }
    if !inject(args.pid, &args.dll) {
        eprintln!("injection skipped/failed; trying to connect to the resident instance");
    }

    std::thread::sleep(Duration::from_millis(500));
    let pipes = match start_host(args.pid) {
        Some(pipes) => pipes,
        None => std::process::exit(1),
    };
    unsafe {
        if !handshake(&pipes) {
            std::process::exit(1);
        }
    }
    let shared = Arc::new(SharedState::new());
    let modules = Arc::new(TargetModules::new(args.pid).expect("cannot query target modules"));

    let stop_reader = Arc::new(AtomicBool::new(false));
    {
        let shared = shared.clone();
        let stop = stop_reader.clone();
        let pipes = pipes.clone();
        let modules = modules.clone();
        std::thread::spawn(move || unsafe {
            while !stop.load(Ordering::Relaxed) {
                let Some(msg) = pipes.read_message() else {
                    shared.search_completion.observe_disconnect();
                    break;
                };
                handle_frame(&shared, &modules, &msg);
            }
        });
    }

    for spec in &args.remove_hooks {
        match removal_address(spec, &modules) {
            Ok(address) => {
                println!("=== removing hook at {address:#x} ===");
                let frame = lunahook_rs::protocol::rpc_frame(
                    rpc_id::REMOVE_HOOK,
                    &[&address.to_le_bytes()],
                )
                .unwrap();
                unsafe {
                    pipes.write_message(&frame);
                }
                if !shared.removed_hooks.wait(address, Duration::from_secs(2)) {
                    eprintln!("hook removal was not acknowledged: {address:#x}");
                }
            }
            Err(error) => eprintln!("cannot remove {spec}: {error}"),
        }
    }
    if args.restore_hooks {
        println!("=== restoring removed hooks ===");
        let frame = lunahook_rs::protocol::rpc_frame(rpc_id::RESTORE_REMOVED_HOOKS, &[]).unwrap();
        unsafe {
            pipes.write_message(&frame);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    let probe_options = lunahook_rs::engine::probe::pack_probe_options(
        args.probe_slots as usize,
        args.probe_depth as usize,
    ) as u32;
    for spec in &args.probe_hooks {
        match removal_address(spec, &modules) {
            Ok(address) => {
                println!("=== probing {address:#x} ===");
                let frame = lunahook_rs::protocol::rpc_frame(
                    rpc_id::INSTALL_PROBE,
                    &[&address.to_le_bytes(), &probe_options.to_le_bytes()],
                )
                .unwrap();
                unsafe {
                    pipes.write_message(&frame);
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(error) => eprintln!("cannot probe {spec}: {error}"),
        }
    }
    for code in &args.add_hooks {
        match parse_hook_code(code) {
            Ok(hp) if hp.text_fun != 0 || hp.filter_fun != 0 => eprintln!(
                "cannot add {code}: X hook codes need an engine callback; use --restore-hooks"
            ),
            Ok(hp) => {
                println!("=== adding hook {code} ===");
                let frame =
                    lunahook_rs::protocol::rpc_frame(rpc_id::NEW_HOOK, &[struct_bytes(&hp)])
                        .unwrap();
                unsafe {
                    pipes.write_message(&frame);
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(error) => eprintln!("cannot add hook: {error}"),
        }
    }

    let searching = args.search || args.force_search;
    let engine_attached = if !searching || args.force_search {
        false
    } else {
        let outcome = shared
            .hijack_outcome
            .wait(Duration::from_millis(HIJACK_WAIT_MS));
        if outcome == HijackState::Pending {
            eprintln!(
                "engine detection did not report within {HIJACK_WAIT_MS} ms; searching anyway"
            );
        }
        outcome == HijackState::Attached
    };

    if !searching || engine_attached {
        if engine_attached {
            println!(
                "=== an engine attached its own hooks; FIND_HOOK skipped (pass --force-search to override) ==="
            );
        }
        println!("=== FIND_HOOK skipped; using engine hooks only (pass --search to probe) ===");
    } else {
        let boundary = modules.main_module();
        println!(
            "=== FIND_HOOK: probing {} for {} ms - advance game text NOW ===",
            if boundary.is_empty() {
                "the main module"
            } else {
                boundary.as_str()
            },
            args.search_ms
        );
        let sp = build_search_param(
            args.search_ms,
            &boundary,
            args.search_span,
            args.search_from,
        );
        let frame =
            lunahook_rs::protocol::rpc_frame(rpc_id::FIND_HOOK, &[struct_bytes(&sp)]).unwrap();
        unsafe {
            if !pipes.write_message(&frame) {
                eprintln!("failed to send FIND_HOOK");
                std::process::exit(1);
            }
        }
        let search_timeout = Duration::from_millis(args.search_ms as u64 + 120_000);
        match shared.search_completion.wait(search_timeout) {
            SearchState::Complete => {}
            SearchState::Disconnected => {
                eprintln!("FIND_HOOK pipe disconnected; stopping without installing hooks");
                std::process::exit(1);
            }
            SearchState::Pending => eprintln!(
                "FIND_HOOK report timed out after {} ms; installing the candidates received so far",
                search_timeout.as_millis()
            ),
        }

        let found = std::mem::take(&mut *shared.found.lock().unwrap());
        let chosen = choose_found_candidates(found, args.install);
        if chosen.is_empty() {
            println!(
                "=== no candidate hooks reported; try again after advancing more game text ==="
            );
        }
        for pick in &chosen {
            let code = hookcode::generate(&pick.hp, &*modules);
            println!("=== installing {code} ===");
            let frame =
                lunahook_rs::protocol::rpc_frame(rpc_id::NEW_HOOK, &[struct_bytes(&pick.hp)])
                    .unwrap();
            unsafe {
                pipes.write_message(&frame);
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    println!(
        "=== streaming text for {}s - advance game dialogue ===",
        args.stream_secs
    );

    let deadline = Instant::now() + Duration::from_secs(args.stream_secs);
    while Instant::now() < deadline {
        std::thread::sleep(FLUSH_TICK);
        flush_text_threads(false);
    }
    flush_text_threads(true);
    stop_reader.store(true, Ordering::Relaxed);
    println!(
        "=== done, {} text lines captured ===",
        TEXT_LINES.load(Ordering::Relaxed)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_param_carries_the_named_boundary_module() {
        let sp = build_search_param(30_000, "WithRibbon.exe", 0, 0);
        let name: String = sp
            .boundary_module
            .iter()
            .take_while(|&&unit| unit != 0)
            .map(|&unit| char::from_u32(u32::from(unit)).expect("BMP name"))
            .collect();
        assert_eq!(name, "WithRibbon.exe");
        assert_eq!(sp.search_time_ms, 30_000);

        let empty = build_search_param(30_000, "", 0, 0);
        assert_eq!(empty.boundary_module[0], 0);
    }

    fn sjis_threads() -> TextThreads {
        FORCED_CODEPAGE.store(932, Ordering::Relaxed);
        TextThreads {
            threads: Vec::new(),
            last_push: None,
        }
    }

    #[test]
    fn single_byte_pushes_pair_into_characters_and_merge_into_one_sentence() {
        let mut threads = sjis_threads();
        let key = (0xf6d8ef, 0x696c4363, 0);
        for byte in [0x82, 0xa0, 0x82, 0xa2] {
            threads.push(key, 0, 0, &[byte]);
        }

        let due = threads.take_due(true);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, key);
        assert_eq!(due[0].2, "あい");
    }

    #[test]
    fn interleaved_hooks_keep_their_own_sentences() {
        let mut threads = sjis_threads();
        let first = (0xf6d8ef, 0x696c47e7, 0);
        let second = (0x101c2ca, 0x696c4d8b, 0);
        for (key, byte) in [
            (first, 0x82),
            (second, 0x82),
            (first, 0xa0),
            (second, 0xa4),
            (first, 0x82),
            (second, 0x82),
            (first, 0xa2),
            (second, 0xa6),
        ] {
            threads.push(key, 0, 0, &[byte]);
        }

        let due = threads.take_due(true);
        assert_eq!(due.len(), 2);
        assert_eq!(due[0], (first, 0, "あい".to_string()));
        assert_eq!(due[1], (second, 0, "うえ".to_string()));
    }

    #[test]
    fn full_string_hooks_separate_their_sentences_with_a_newline() {
        let mut threads = sjis_threads();
        let key = (0x401000, 0, 0);
        let flags = HookType::USING_STRING.union(HookType::FULL_STRING).bits();
        threads.push(key, flags, 0, b"\x82\xa0\x82\xa2");
        threads.push(key, flags, 0, b"\x82\xa4\x82\xa6");

        let due = threads.take_due(true);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].2, "あい\nうえ\n");
    }

    #[test]
    fn using_string_hooks_separate_their_sentences_without_full_string() {
        let mut threads = sjis_threads();
        let key = (0x60a990, 0, 1);
        let flags = HookType::USING_STRING.bits();
        threads.push(key, flags, 0, b"\x82\xa0\x82\xa2");
        threads.push(key, flags, 0, b"\x82\xa4\x82\xa6");

        let due = threads.take_due(true);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].2, "あい\nうえ\n");
    }

    #[test]
    fn using_char_wins_over_using_string_when_both_are_set() {
        let mut threads = sjis_threads();
        let key = (0x65c080, 0, 0);
        let flags = HookType::USING_CHAR.union(HookType::USING_STRING).bits();
        threads.push(key, flags, 0, b"\x82\xa0");
        threads.push(key, flags, 0, b"\x82\xa2");

        let due = threads.take_due(true);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].2, "あい");
    }

    #[test]
    fn a_one_character_push_gets_no_newline() {
        let mut threads = sjis_threads();
        let key = (0x401000, 0, 0);
        let flags = HookType::USING_STRING.bits();
        threads.push(key, flags, 0, b"\x82\xa0");
        threads.push(key, flags, 0, b"\x82\xa2");

        let due = threads.take_due(true);
        assert_eq!(due[0].2, "あい");
    }

    #[test]
    fn a_sentence_waits_for_the_flush_delay() {
        FLUSH_DELAY_MS.store(60_000, Ordering::Relaxed);
        let mut threads = sjis_threads();
        let key = (0x401000, 0, 0);
        threads.push(key, 0, 0, b"\x82\xa0");

        assert!(threads.take_due(false).is_empty());
        assert_eq!(threads.take_due(true).len(), 1);
    }

    #[test]
    fn handshake_rpc_parser_requires_an_exact_frame_and_arguments() {
        let key = 17i32.to_le_bytes();
        let frame =
            lunahook_rs::protocol::rpc_frame(rpc_id::REQUEST_I18N, &[&key, b"Installing hook"])
                .unwrap();
        let (id, args) = parse_rpc_args(&frame).expect("well-formed RPC frame");
        assert_eq!(id, rpc_id::REQUEST_I18N);
        assert_eq!(args, [&key[..], &b"Installing hook"[..]]);

        let mut with_suffix = frame.clone();
        with_suffix.push(0);
        assert!(parse_rpc_args(&with_suffix).is_none());
    }

    #[test]
    fn handshake_rpc_parser_rejects_truncated_length_prefixed_argument() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&rpc_id::REQUEST_I18N.to_le_bytes());
        frame.extend_from_slice(&8u32.to_le_bytes());
        frame.extend_from_slice(&8u32.to_le_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]);
        assert!(parse_rpc_args(&frame).is_none());
    }

    #[test]
    fn handshake_file_evidence_includes_root_and_direct_children() {
        let root = std::env::temp_dir().join(format!(
            "lunactl-handshake-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let child_dir = root.join("Data");
        fs::create_dir_all(&child_dir).unwrap();
        fs::write(root.join("RIO.INI"), b"[ShinaRio v2.50]").unwrap();
        fs::write(child_dir.join("scene.war"), b"").unwrap();

        let evidence: Vec<String> = collect_check_files(&root)
            .into_iter()
            .map(|units| String::from_utf16_lossy(&units))
            .collect();
        assert!(evidence.iter().any(|path| path == "RIO.INI"));
        assert!(evidence.iter().any(|path| path == "Data"));
        assert!(evidence.iter().any(|path| path == r"Data\scene.war"));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn generic_hook_search_is_off_unless_asked_for() {
        let args = parse_args_from([
            "--pid".to_string(),
            "1234".to_string(),
            "--dll".to_string(),
            "hook.dll".to_string(),
            "--stream-secs".to_string(),
            "7".to_string(),
            "--log".to_string(),
            "full.log".to_string(),
        ]);

        assert_eq!(args.pid, 1234);
        assert_eq!(args.dll, "hook.dll");
        assert!(!args.search);
        assert_eq!(args.stream_secs, 7);
        assert_eq!(args.log, "full.log");

        let asked = parse_args_from([
            "--pid".to_string(),
            "1234".to_string(),
            "--search".to_string(),
        ]);
        assert!(asked.search);
    }

    #[test]
    fn file_logging_is_on_by_default_and_can_be_disabled() {
        let default = parse_args_from(["--pid".to_string(), "1234".to_string()]);
        assert_eq!(default.log, "lunactl.log");

        let disabled = parse_args_from([
            "--pid".to_string(),
            "1234".to_string(),
            "--no-log".to_string(),
        ]);
        assert!(disabled.log.is_empty());
    }

    #[test]
    fn live_hook_commands_parse() {
        let args = parse_args_from([
            "--pid".to_string(),
            "1234".to_string(),
            "--add-hook".to_string(),
            "HW-4@15E55C:SiglusEngine.exe".to_string(),
            "--remove-hook".to_string(),
            "EHWXN0@278B74:SiglusEngine.exe".to_string(),
            "--restore-hooks".to_string(),
        ]);
        assert_eq!(args.add_hooks, ["HW-4@15E55C:SiglusEngine.exe"]);
        assert_eq!(args.remove_hooks, ["EHWXN0@278B74:SiglusEngine.exe"]);
        assert!(args.restore_hooks);
    }

    #[test]
    fn module_relative_hook_code_resolves_for_removal() {
        let modules = TargetModules {
            pid: 1,
            snapshot: Mutex::new(vec![(0x100000, 0x400000, "siglusengine.exe".to_string())]),
            main: Mutex::new("SiglusEngine.exe".to_string()),
        };
        assert_eq!(
            removal_address("EHWXN0@278B74:SiglusEngine.exe", &modules).unwrap(),
            0x378b74
        );
        assert_eq!(removal_address("0x378b74", &modules).unwrap(), 0x378b74);
    }

    #[test]
    fn the_old_no_search_flag_still_parses() {
        let args = parse_args_from([
            "--pid".to_string(),
            "1234".to_string(),
            "--search".to_string(),
            "--no-search".to_string(),
        ]);
        assert!(!args.search);
    }

    #[test]
    fn found_candidates_restore_shift_jis_dialogue() {
        let hp = RawHookParam {
            hook_type: (HookType::CODEC_UTF16 | HookType::USING_STRING).bits(),
            codepage: 932,
            ..RawHookParam::default()
        };
        let mut blob = vec![
            0x82, 0xb1, 0x82, 0xf1, 0x82, 0xc9, 0x82, 0xbf, 0x82, 0xcd, 0x81, 0x41, 0x93, 0x56,
            0x90, 0x5f, 0x97, 0x90, 0x96, 0x9f, 0x82, 0xc5, 0x82, 0xb7, 0x81, 0x42,
        ];
        blob.extend_from_slice(&[0, 0]);

        let candidates = decode_found_candidates(&hp, &blob);
        let restored = candidates
            .iter()
            .find(|candidate| candidate.text == "こんにちは、天神乱漫です。")
            .expect("CP932 후보가 있어야 한다");
        assert_eq!(restored.hp.codepage, 932);
        assert_eq!(restored.hp.hook_type & HookType::CODEC_UTF16.bits(), 0);
    }

    #[test]
    fn found_candidates_restore_utf8_dialogue() {
        let hp = RawHookParam {
            hook_type: (HookType::CODEC_UTF16 | HookType::USING_STRING).bits(),
            codepage: 932,
            ..RawHookParam::default()
        };
        let mut blob = "こんにちは、天神乱漫です。".as_bytes().to_vec();
        blob.extend_from_slice(&[0, 0]);

        let candidates = decode_found_candidates(&hp, &blob);
        let restored = candidates
            .iter()
            .find(|candidate| {
                candidate.text == "こんにちは、天神乱漫です。" && candidate.hp.codepage == CP_UTF8
            })
            .expect("UTF-8 후보가 있어야 한다");
        assert_eq!(restored.hp.hook_type & HookType::CODEC_UTF16.bits(), 0);
    }

    #[test]
    fn csharp_found_result_stays_utf16_only() {
        let hp = RawHookParam {
            hook_type: (HookType::CODEC_UTF16 | HookType::USING_STRING | HookType::CSHARP_STRING)
                .bits(),
            codepage: 932,
            ..RawHookParam::default()
        };
        let mut blob = "こんにちは、天神乱漫です。"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        blob.extend_from_slice(&[0, 0]);

        let candidates = decode_found_candidates(&hp, &blob);
        assert_eq!(candidates.len(), 1);
        assert_ne!(candidates[0].hp.hook_type & HookType::CODEC_UTF16.bits(), 0);
    }

    #[test]
    fn found_result_requires_more_than_twelve_utf16_units() {
        let hp = RawHookParam {
            hook_type: HookType::CODEC_UTF16.bits(),
            ..RawHookParam::default()
        };
        let blob = |text: &str| {
            text.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let wide_count = |text: &str| {
            decode_found_candidates(&hp, &blob(text))
                .into_iter()
                .filter(|candidate| candidate.hp.hook_type & HookType::CODEC_UTF16.bits() != 0)
                .count()
        };
        assert_eq!(wide_count("あいうえおかきくけこさし"), 0);
        assert_eq!(wide_count("あいうえおかきくけこさしす"), 1);
    }

    #[test]
    fn output_payload_uses_hook_codepage() {
        let bytes = [
            0x82, 0xb1, 0x82, 0xf1, 0x82, 0xc9, 0x82, 0xbf, 0x82, 0xcd, 0x81, 0x41, 0x93, 0x56,
            0x90, 0x5f, 0x97, 0x90, 0x96, 0x9f, 0x82, 0xc5, 0x82, 0xb7, 0x81, 0x42,
        ];
        assert_eq!(
            decode_payload(HookType::USING_STRING.bits(), 932, &bytes),
            "こんにちは、天神乱漫です。"
        );
    }

    #[test]
    fn candidate_score_prefers_clean_japanese() {
        let hp = RawHookParam::default();
        let japanese = FoundHook {
            hp,
            text: "こんにちは、天神乱漫です。".to_string(),
        };
        let garbled = FoundHook {
            hp,
            text: "呷敨敭慂正牧畯摮硅呷敨敭慂正牧畯摮硅".to_string(),
        };
        assert!(score_found(&japanese) > score_found(&garbled));
    }

    #[test]
    fn candidate_selection_rejects_garbage_and_keeps_best_decode_per_address() {
        let mut hp = RawHookParam::new(0x401000);
        hp.hook_type = HookType::USING_STRING.bits();
        hp.codepage = 932;
        let mut garbage_hp = hp;
        garbage_hp.address = 0x402000;
        let garbage = FoundHook {
            hp: garbage_hp,
            text: "呷敨敭慂正牧畯摮硅プｼｦ".to_string(),
        };
        let japanese = FoundHook {
            hp,
            text: "こんにちは、天神乱漫です。".to_string(),
        };

        let chosen = choose_found_candidates(vec![garbage, japanese.clone()], 10);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].text, japanese.text);
    }

    #[test]
    fn japanese_punctuation_does_not_make_binary_text_a_dialogue() {
        let mut hp = RawHookParam::new(0x401000);
        hp.hook_type = HookType::USING_STRING.bits();
        hp.codepage = 932;
        let garbage = FoundHook {
            hp,
            text: "句]ﾃ瑞振駆QSV右・}・".to_string(),
        };

        assert!(choose_found_candidates(vec![garbage], 10).is_empty());
    }

    #[test]
    fn search_completion_waits_for_report_marker() {
        let completion = Arc::new(SearchCompletion::default());
        let sender = completion.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            sender.observe_log("FIND_HOOK: report complete, 12 records reported");
        });

        assert_eq!(
            completion.wait(Duration::from_secs(1)),
            SearchState::Complete
        );
        thread.join().unwrap();
    }

    #[test]
    fn unrelated_log_does_not_complete_search() {
        let completion = SearchCompletion::default();
        completion.observe_log("FIND_HOOK: capture finished, 12 slots claimed");
        assert_eq!(
            completion.wait(Duration::from_millis(10)),
            SearchState::Pending
        );
    }

    #[test]
    fn attach_success_marks_the_hijack_as_attached() {
        let outcome = HijackOutcome::default();
        outcome.observe_log("matched engine: Waffle");
        assert_eq!(
            outcome.wait(Duration::from_millis(10)),
            HijackState::Pending
        );

        outcome.observe_log("attach success: Waffle");
        assert_eq!(outcome.wait(Duration::from_secs(1)), HijackState::Attached);

        outcome.observe_log("no engine matched; GDI/PC fallback hooks installed: 29 + 23");
        assert_eq!(outcome.wait(Duration::from_secs(1)), HijackState::Attached);
    }

    #[test]
    fn gdi_fallback_leaves_the_search_enabled() {
        let outcome = HijackOutcome::default();
        outcome.observe_log("certain engine H_do_C: scan stopped");
        outcome.observe_log("no engine matched; GDI/PC fallback hooks installed: 29 + 23");
        assert_eq!(outcome.wait(Duration::from_secs(1)), HijackState::Fallback);
    }

    #[test]
    fn force_search_flag_parses() {
        let args = parse_args_from([
            "--pid".to_string(),
            "1234".to_string(),
            "--force-search".to_string(),
        ]);
        assert!(args.force_search);
        assert!(!args.search);
    }

    #[test]
    fn search_completion_stops_when_pipe_disconnects() {
        let completion = SearchCompletion::default();
        completion.observe_disconnect();
        assert_eq!(
            completion.wait(Duration::from_secs(1)),
            SearchState::Disconnected
        );
    }

    #[test]
    fn repeated_full_line_is_dropped_but_a_repeated_single_glyph_is_kept() {
        let key = |text: &str| (0x43af2eu64, 0u64, 0u64, text.to_string());
        let mut last = None;

        assert!(!note_repeated_line(&mut last, key("問題ない")));
        assert!(note_repeated_line(&mut last, key("問題ない")));

        assert!(!note_repeated_line(&mut last, key("―")));
        assert!(!note_repeated_line(&mut last, key("―")));
        assert!(!note_repeated_line(&mut last, key("ネ")));
    }

    #[test]
    fn repeated_line_is_scoped_to_one_thread_context() {
        let mut last = None;
        assert!(!note_repeated_line(
            &mut last,
            (0x43af2e, 0, 0, "満遍なく頼む".to_string())
        ));
        assert!(!note_repeated_line(
            &mut last,
            (0x43af2e, 0, 1, "満遍なく頼む".to_string())
        ));
    }

    #[test]
    fn line_trimming_keeps_a_full_width_space() {
        assert_eq!(trim_text_line("\r\n 満遍なく頼む \t"), "満遍なく頼む");
        assert_eq!(trim_text_line("\u{3000}"), "\u{3000}");
        assert_eq!(trim_text_line("  \r\n"), "");
    }
}
