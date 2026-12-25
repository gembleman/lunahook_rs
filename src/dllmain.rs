#![allow(non_snake_case)]

use crate::host::HostSession;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{
    CloseHandle, FALSE, GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE, TRUE,
};
use windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW;
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, FreeLibraryAndExitThread,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_ALL_ACCESS, FILE_MAP_EXECUTE, MapViewOfFile,
    PAGE_EXECUTE_READWRITE, UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, CreateThread, GetCurrentProcessId};

const DLL_PROCESS_ATTACH: u32 = 1;
const DLL_PROCESS_DETACH: u32 = 0;
const ERROR_ALREADY_EXISTS: u32 = 183;

const ITH_HOOKMAN_MUTEX_PREFIX: &str = "LUNA_VNR_HOOKMAN_";

const EMBED_SHARED_MEM: &str = "EMBED_SHARED_MEM";

static DETACHING: AtomicBool = AtomicBool::new(false);

pub static DONT_DETACH: AtomicBool = AtomicBool::new(false);

static INSTANCE: AtomicUsize = AtomicUsize::new(0);

static HOOKMAN_MUTEX: AtomicUsize = AtomicUsize::new(0);

static SESSION: OnceLock<Arc<HostSession>> = OnceLock::new();

static SHARED_MEM_MAPPING: AtomicUsize = AtomicUsize::new(0);
static SHARED_MEM_VIEW: AtomicUsize = AtomicUsize::new(0);

fn object_name(prefix: &str, pid: u32, out: &mut [u16]) -> usize {
    let mut index = 0;
    for unit in prefix.encode_utf16() {
        if index + 1 >= out.len() {
            break;
        }
        out[index] = unit;
        index += 1;
    }

    let digits_start = index;
    let mut value = pid;
    loop {
        out[index] = u16::from(b'0') + (value % 10) as u16;
        index += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out[digits_start..index].reverse();
    out[index] = 0;
    index + 1
}

fn attach(module: HANDLE) -> i32 {
    INSTANCE.store(module as usize, Ordering::SeqCst);
    let pid = unsafe { GetCurrentProcessId() };

    let mut name = [0u16; 96];
    object_name(ITH_HOOKMAN_MUTEX_PREFIX, pid, &mut name);
    let guard = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if guard.is_null() {
        return FALSE;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(guard) };
        return FALSE;
    }
    HOOKMAN_MUTEX.store(guard as usize, Ordering::SeqCst);
    unsafe { DisableThreadLibraryCalls(module) };

    let size = std::mem::size_of::<crate::protocol::CommonSharedMem>() as u32;
    let mut name = [0u16; 96];
    object_name(EMBED_SHARED_MEM, pid, &mut name);
    let mapping = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_EXECUTE_READWRITE,
            0,
            size,
            name.as_ptr(),
        )
    };
    if !mapping.is_null() {
        let view = unsafe {
            MapViewOfFile(
                mapping,
                FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE,
                0,
                0,
                size as usize,
            )
        };
        if view.Value.is_null() {
            unsafe { CloseHandle(mapping) };
        } else {
            unsafe { std::ptr::write_bytes(view.Value as *mut u8, 0, size as usize) };
            SHARED_MEM_MAPPING.store(mapping as usize, Ordering::SeqCst);
            SHARED_MEM_VIEW.store(view.Value as usize, Ordering::SeqCst);
        }
    }

    let thread = unsafe {
        CreateThread(
            std::ptr::null(),
            0,
            Some(pipe_thread_entry),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
        )
    };
    if !thread.is_null() {
        unsafe { CloseHandle(thread) };
    }
    TRUE
}

fn detach() {
    DETACHING.store(true, Ordering::SeqCst);

    crate::hijackfuns::remove_windows_font_functions();
    if let Some(session) = SESSION.get() {
        session.clear_all();
    }
    let view = SHARED_MEM_VIEW.swap(0, Ordering::SeqCst);
    let mapping = SHARED_MEM_MAPPING.swap(0, Ordering::SeqCst) as HANDLE;
    if view != 0 {
        unsafe {
            UnmapViewOfFile(
                windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: view as *mut c_void,
                },
            )
        };
    }
    if !mapping.is_null() {
        unsafe { CloseHandle(mapping) };
    }
    let guard = HOOKMAN_MUTEX.swap(0, Ordering::SeqCst) as HANDLE;
    if !guard.is_null() {
        unsafe { CloseHandle(guard) };
    }
}

pub(crate) fn debug_log(message: &str) {
    let mut wide: Vec<u16> = format!("[lunahook] {message}\n").encode_utf16().collect();
    wide.push(0);
    unsafe { OutputDebugStringW(wide.as_ptr()) };
}

unsafe extern "system" fn pipe_thread_entry(_: *mut c_void) -> u32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let pid = unsafe { GetCurrentProcessId() };
        debug_log(&format!("pipe_thread_entry 시작 (pid={pid})"));
        let session = SESSION.get_or_init(|| Arc::new(HostSession::new()));
        crate::host::connect_and_run(session.clone(), &DETACHING);
        debug_log("pipe_thread_entry: connect_and_run 반환");
    }));
    if result.is_err() {
        debug_log("pipe_thread_entry: 패닉으로 종료");
    }
    0
}

pub fn self_unload() -> bool {
    let module = INSTANCE.load(Ordering::SeqCst);
    if module == 0 {
        return false;
    }

    unsafe { FreeLibraryAndExitThread(module as HMODULE, 0) }
}

pub fn shared_mem_view() -> *mut crate::protocol::CommonSharedMem {
    SHARED_MEM_VIEW.load(Ordering::SeqCst) as *mut crate::protocol::CommonSharedMem
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    module: windows_sys::Win32::Foundation::HMODULE,
    reason: u32,
    reserved: *mut c_void,
) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match reason {
        DLL_PROCESS_ATTACH => attach(module as HANDLE),
        DLL_PROCESS_DETACH => {
            let process_is_exiting = !reserved.is_null();
            if !process_is_exiting {
                detach();
            }
            TRUE
        }
        _ => TRUE,
    }));
    match result {
        Ok(value) => value,
        Err(_) => FALSE,
    }
}
