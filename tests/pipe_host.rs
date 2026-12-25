#![cfg(windows)]

use lunahook_rs::engine::Architecture;
#[cfg(target_arch = "x86_64")]
use lunahook_rs::engine::config::Register;
use lunahook_rs::engine::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
};
#[cfg(target_arch = "x86")]
use lunahook_rs::engine::config::{StackSlot, X86StackSlot};
use lunahook_rs::host::{PipeTextSink, WireHookState};
use lunahook_rs::params::{HookType, RawHookParam};
use lunahook_rs::protocol::{RPC_BLOB_PREFIX, TextOutputHeader, ThreadParam, rpc_id};
use lunahook_rs::registry::HookRegistry;
use lunahook_rs::text::TextReadOptions;
use std::collections::HashMap;
use std::mem::offset_of;
use std::sync::{
    Arc, Mutex, OnceLock, RwLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug, Default)]
struct CapturePipe {
    written: Mutex<Vec<Vec<u8>>>,
}

impl lunahook_rs::host::PipeIo for CapturePipe {
    fn read_host(&self, _buf: &mut [u8]) -> Option<usize> {
        None
    }
    fn write_hook(&self, bytes: &[u8]) -> bool {
        self.written.lock().unwrap().push(bytes.to_vec());
        true
    }
}

#[inline(never)]
extern "system" fn wire_target(value: *const u16) -> usize {
    value as usize
}

static TARGET_HITS: AtomicUsize = AtomicUsize::new(0);
static TARGET_ADDRESS: AtomicUsize = AtomicUsize::new(0);

fn raw_hook_param(address: usize) -> RawHookParam {
    let mut raw = RawHookParam {
        address: address as u64,
        #[cfg(target_arch = "x86_64")]
        offset: -80,
        #[cfg(target_arch = "x86")]
        offset: 4,

        hook_type: (HookType::USING_STRING | HookType::CODEC_UTF16).bits(),
        ..RawHookParam::default()
    };

    let name = b"UserHook1\0";
    raw.name[..name.len()].copy_from_slice(name);
    raw
}

#[test]
fn pipe_text_sink_emits_wire_message_from_live_hook() {
    let _guard = serial();
    TARGET_HITS.store(0, Ordering::SeqCst);

    let target = std::hint::black_box(wire_target as *const () as usize);
    TARGET_ADDRESS.store(target, Ordering::SeqCst);

    let config = HookConfig {
        architecture: Architecture::host(),
        name: "UserHook1",
        hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF16),
        extraction: ExtractionSpec {
            source: {
                #[cfg(target_arch = "x86_64")]
                {
                    ExtractionSource::Register(Register::Rcx)
                }
                #[cfg(target_arch = "x86")]
                {
                    ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
                }
            },
            encoding: SourceEncoding::Utf16,
            read: TextReadOptions::null_terminated(4096),
            indirect: Indirection::Direct,
            length_offset: None,
            padding: 0,
        },
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    };

    let pipe = Arc::new(CapturePipe::default());
    let wire: Arc<RwLock<HashMap<usize, WireHookState>>> = Arc::new(RwLock::new(HashMap::new()));
    let raw = raw_hook_param(target);
    wire.write()
        .unwrap()
        .insert(target, WireHookState::new(raw));
    let io_slot: Arc<RwLock<Option<Arc<dyn lunahook_rs::host::PipeIo>>>> =
        Arc::new(RwLock::new(Some(pipe.clone())));
    let sink = PipeTextSink::new(io_slot, wire, 4242);

    let mut registry = HookRegistry::new();
    let id = unsafe {
        lunahook_rs::install::install_candidate(
            &mut registry,
            HookCandidate {
                address: target,
                config,
            },
            Arc::new(sink),
        )
    }
    .expect("install");

    let message = "こんにちは";
    let mut wide: Vec<u16> = message.encode_utf16().collect();
    wide.push(0);
    TARGET_HITS.fetch_add(1, Ordering::SeqCst);
    std::hint::black_box(wire_target(wide.as_ptr()));

    let written = pipe.written.lock().unwrap();
    assert_eq!(written.len(), 1, "one TextOutput message expected");
    let bytes = &written[0];

    let image = RPC_BLOB_PREFIX;
    assert_eq!(
        u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
        rpc_id::OUTPUT_TEXT
    );
    assert_eq!(
        u32::from_le_bytes(bytes[image - 4..image][..4].try_into().unwrap()),
        (std::mem::size_of::<TextOutputHeader>() + message.encode_utf16().count() * 2) as u32,
        "the u32 blob length covers header + payload"
    );

    let tp = &bytes[image + offset_of!(TextOutputHeader, tp)..];
    assert_eq!(
        u32::from_le_bytes(
            tp[offset_of!(ThreadParam, process_id)..][..4]
                .try_into()
                .unwrap()
        ),
        4242
    );
    assert_eq!(
        u64::from_le_bytes(tp[offset_of!(ThreadParam, addr)..][..8].try_into().unwrap()),
        target as u64
    );

    let retn = u64::from_le_bytes(tp[offset_of!(ThreadParam, ctx)..][..8].try_into().unwrap());
    assert_ne!(retn, 0);
    assert_eq!(
        u64::from_le_bytes(tp[offset_of!(ThreadParam, ctx2)..][..8].try_into().unwrap()),
        0
    );

    let hp = &bytes[image + offset_of!(TextOutputHeader, hp)..];
    assert_eq!(
        u64::from_le_bytes(
            hp[offset_of!(RawHookParam, address)..][..8]
                .try_into()
                .unwrap()
        ),
        target as u64
    );

    let kind = u64::from_le_bytes(
        bytes[image + offset_of!(TextOutputHeader, kind)..][..8]
            .try_into()
            .unwrap(),
    );
    assert_eq!(kind, config.hook_type.bits());

    let payload = &bytes[image + std::mem::size_of::<TextOutputHeader>()..];
    let expected: Vec<u8> = message
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    assert_eq!(payload, &expected[..]);

    drop(written);
    registry.remove(id).expect("remove");
    lunahook_rs::install::uninstall_candidate(target);
}

#[test]
fn full_duplex_round_trip_with_real_named_pipes() {
    use lunahook_rs::host::{HostSession, WinModuleResolver, connect_and_run};
    use lunahook_rs::protocol::{COMPATIBLE_SIG_BYTES, VERSION_WIRE_SIZE};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcessId, SetEvent};

    let _guard = serial();
    let pid = unsafe { GetCurrentProcessId() };

    let hook_name: Vec<u16> = format!(r"\\.\pipe\LUNA_HOOK{pid}")
        .encode_utf16()
        .chain([0])
        .collect();
    let host_name: Vec<u16> = format!(r"\\.\pipe\LUNA_HOST{pid}")
        .encode_utf16()
        .chain([0])
        .collect();
    let hook_server = unsafe {
        CreateNamedPipeW(
            hook_name.as_ptr(),
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            0,
            50_000,
            0,
            std::ptr::null(),
        )
    };
    let host_server = unsafe {
        CreateNamedPipeW(
            host_name.as_ptr(),
            PIPE_ACCESS_OUTBOUND,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            50_000,
            0,
            0,
            std::ptr::null(),
        )
    };
    if hook_server == INVALID_HANDLE_VALUE || host_server == INVALID_HANDLE_VALUE {
        let hook_display: String = hook_name
            .iter()
            .take_while(|&&u| u != 0)
            .map(|&u| char::from_u32(u32::from(u)).unwrap_or('?'))
            .collect();
        panic!("CreateNamedPipeW failed: {} for {hook_display}", unsafe {
            GetLastError()
        });
    }

    let event_name: Vec<u16> = format!("LUNA_PIPE_AVAILABLE{pid}")
        .encode_utf16()
        .chain([0])
        .collect();
    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, event_name.as_ptr()) };
    assert!(!event.is_null());

    let session = Arc::new(HostSession::new_with(None, Box::new(WinModuleResolver)));
    let detaching = Arc::new(AtomicBool::new(false));
    let detaching_thread = detaching.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        connect_and_run(session, &detaching_thread);
        let _ = done_tx.send(());
    });

    unsafe { SetEvent(event) };
    let connect = |pipe: HANDLE| {
        let ok = unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) };
        ok != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED
    };
    assert!(connect(host_server), "host pipe connect");
    assert!(connect(hook_server), "hook pipe connect");

    let mut version = [0u8; VERSION_WIRE_SIZE];
    read_exact_win(hook_server, &mut version);
    let mut guid = [0u8; 16];
    read_exact_win(hook_server, &mut guid);
    assert_eq!(guid, COMPATIBLE_SIG_BYTES, "GUID must match compatible_sig");
    let mut len_bytes = [0u8; 4];
    read_exact_win(hook_server, &mut len_bytes);
    let cwd_len = u32::from_le_bytes(len_bytes) as usize;
    let mut cwd = vec![0u8; cwd_len * 2];
    read_exact_win(hook_server, &mut cwd);
    assert!(cwd_len > 0);

    let entry = "fake.bin";
    let entry_units: Vec<u16> = entry.encode_utf16().collect();
    write_win(host_server, &(entry_units.len() as u32).to_le_bytes());
    let mut entry_bytes = Vec::new();
    for unit in &entry_units {
        entry_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    write_win(host_server, &entry_bytes);
    write_win(host_server, &(-1i32).to_le_bytes());

    let mut prepared = [0u8; 8];
    read_exact_win(hook_server, &mut prepared);
    assert_eq!(
        u32::from_le_bytes(prepared[0..4].try_into().unwrap()),
        rpc_id::NOTIFY_PREPARED_OK
    );
    assert_eq!(u32::from_le_bytes(prepared[4..8].try_into().unwrap()), 0);

    let mut message = vec![0u8; 2048];
    let summary = (0..64).find_map(|_| {
        let count = read_message(hook_server, &mut message).expect("hook pipe read");
        if count == 0 {
            return None;
        }
        let msg = &message[..count];
        if u32::from_le_bytes(msg[0..4].try_into().unwrap()) != rpc_id::NOTIFY_TEXT {
            return None;
        }
        frame_args(msg)
            .get(2)
            .map(|text| String::from_utf8_lossy(text).into_owned())
            .filter(|text| text.contains("GDI/PC fallback"))
    });
    assert!(
        summary
            .as_deref()
            .is_some_and(|text| text.contains("hooks installed")),
        "expected the GDI/PC fallback summary log, got: {summary:?}"
    );

    assert_eq!(lunahook_rs::host::check_files(), vec!["fake.bin"]);

    write_win(
        host_server,
        &lunahook_rs::protocol::rpc_frame(rpc_id::DETACH, &[]).expect("DETACH frame fits"),
    );
    let mut trailer = [0u8; 1];
    let _ = read_message(hook_server, &mut trailer);

    detaching.store(true, Ordering::SeqCst);
    unsafe { SetEvent(event) };
    done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("pipe thread did not exit after DETACH");
    let _ = thread.join();

    unsafe {
        CloseHandle(hook_server);
        CloseHandle(host_server);
        CloseHandle(event);
    }
}

fn read_exact_win(pipe: HANDLE, buf: &mut [u8]) {
    let mut filled = 0;
    while filled < buf.len() {
        let mut count = 0u32;
        let ok = unsafe {
            ReadFile(
                pipe,
                buf[filled..].as_mut_ptr() as *mut _,
                (buf.len() - filled) as u32,
                &raw mut count,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if error == 234 && count > 0 {
                filled += count as usize;
                continue;
            }
            panic!(
                "ReadFile failed (error {error}, filled {filled}/{}, want {})",
                buf.len(),
                buf.len() - filled
            );
        }
        assert!(count > 0, "pipe closed early");
        filled += count as usize;
    }
}

fn read_message(pipe: HANDLE, buf: &mut [u8]) -> Option<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let mut count = 0u32;
        let ok = unsafe {
            ReadFile(
                pipe,
                buf[filled..].as_mut_ptr() as *mut _,
                (buf.len() - filled) as u32,
                &raw mut count,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if error == 234 && count > 0 {
                filled += count as usize;
                continue;
            }

            return None;
        }
        if count == 0 {
            return Some(filled);
        }
        filled += count as usize;
        return Some(filled);
    }
    Some(filled)
}

fn frame_args(msg: &[u8]) -> Vec<&[u8]> {
    let payload_size = u32::from_le_bytes(msg[4..8].try_into().unwrap()) as usize;
    let payload = &msg[8..msg.len().min(8 + payload_size)];
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 4 <= payload.len() {
        let len = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + len > payload.len() {
            break;
        }
        out.push(&payload[pos..pos + len]);
        pos += len;
    }
    out
}

fn write_win(pipe: HANDLE, bytes: &[u8]) {
    let mut written = 0u32;
    let ok = unsafe {
        WriteFile(
            pipe,
            bytes.as_ptr() as *const _,
            bytes.len() as u32,
            &raw mut written,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "WriteFile failed");
    assert_eq!(written as usize, bytes.len());
}
