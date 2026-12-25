use super::*;
use crate::embed::EmbedHost;
use crate::protocol::{RPC_BLOB_PREFIX, RpcHeader, TextOutputHeader, rpc_id};
use crate::registry::{DirectReadHook, PollWake};
use std::collections::VecDeque;
use std::mem::{offset_of, size_of};

#[test]
fn get_key_state_uses_the_original_pressed_mask() {
    assert!(!super::embed::key_state_pressed(0));
    assert!(!super::embed::key_state_pressed(0x000f));
    assert!(super::embed::key_state_pressed(0x0010));
    assert!(super::embed::key_state_pressed(0x0080));
    assert!(super::embed::key_state_pressed(-1));
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FakeModules {
    pub base: usize,
    pub module: &'static str,
    pub function_name: &'static str,
    pub function_addr: usize,
    pub ordinal: u16,
    pub ordinal_addr: usize,
    pub loaded: bool,
}

impl FakeModules {
    pub(crate) fn loaded() -> Self {
        Self {
            base: 0x7ff6_0000,
            module: "game.dll",
            function_name: "GameFunc",
            function_addr: 0x1234,
            ordinal: 42,
            ordinal_addr: 0x5678,
            loaded: true,
        }
    }
}

impl ModuleResolver for FakeModules {
    fn module_base(&self, module: &[u16]) -> Option<usize> {
        if !self.loaded {
            return None;
        }
        let name: String = nul_terminated_u16(module)
            .iter()
            .map(|&u| u as u8 as char)
            .collect();
        (name == self.module).then_some(self.base)
    }

    fn function_address(&self, module: &[u16], function: &[u8]) -> Option<usize> {
        if !self.loaded {
            return None;
        }
        let name: String = nul_terminated_u16(module)
            .iter()
            .map(|&u| u as u8 as char)
            .collect();
        if name != self.module {
            return None;
        }
        let function = nul_terminated_u8(function);
        if function == self.function_name.as_bytes() {
            Some(self.function_addr)
        } else if let Some(ordinal) = parse_ordinal(function) {
            (ordinal == self.ordinal).then_some(self.ordinal_addr)
        } else {
            None
        }
    }
}

fn frame_id(message: &[u8]) -> u32 {
    u32_field(message, offset_of!(RpcHeader, id))
}

fn frame_payload(message: &[u8]) -> &[u8] {
    let size = u32_field(message, offset_of!(RpcHeader, payload_size)) as usize;
    &message[size_of::<RpcHeader>()..size_of::<RpcHeader>() + size]
}

fn frame_args(payload: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 4 <= payload.len() {
        let len = u32_field(payload, pos) as usize;
        pos += 4;
        if pos + len > payload.len() {
            break;
        }
        out.push(&payload[pos..pos + len]);
        pos += len;
    }
    out
}

fn struct_image<T>(value: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
}

fn host_frame(id: u32, args: &[&[u8]]) -> Vec<u8> {
    crate::protocol::rpc_frame(id, args).expect("test frames fit PIPE_BUFFER_SIZE")
}

fn log_text(message: &[u8]) -> String {
    let args = log_args(message);
    let body = args
        .get(2)
        .expect("NotifyText carries (kind, codepage, message)");
    String::from_utf8_lossy(body).into_owned()
}

fn log_args(log: &[u8]) -> Vec<&[u8]> {
    frame_args(frame_payload(log))
}

#[test]
fn find_hook_runs_the_collection_runtime_on_its_own_thread() {
    let _serial = run_serial();
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    script_file_list(&pipe, &[]);

    let sp = SearchParam {
        length: 1,
        search_time_ms: 0,
        min_address: 0x1000,
        max_address: 0x1000,
        ..SearchParam::default()
    };
    pipe.push_host(host_frame(rpc_id::FIND_HOOK, &[struct_image(&sp)]));
    pipe.push_host(host_frame(rpc_id::DETACH, &[]));
    session.run(session.current_io().expect("attached pipe"));

    let mut logs: Vec<String> = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        for message in pipe.take_written() {
            if message.len() >= 12 && frame_id(&message) == rpc_id::NOTIFY_TEXT {
                logs.push(log_text(&message));
            }
        }
        if logs
            .iter()
            .any(|text| text.contains("search thread started"))
            && logs.iter().any(|text| text.contains("candidate addresses"))
            && logs
                .iter()
                .any(|text| text.contains("report complete") || text.contains("only supported"))
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        logs.iter()
            .any(|text| text.contains("search thread started")),
        "the command loop never logged the search thread: {logs:?}"
    );
    assert!(
        logs.iter().any(|text| text.contains("report complete"))
            || logs.iter().any(|text| text.contains("only supported")),
        "the search driver never finished (timeout): {logs:?}"
    );

    #[cfg(windows)]
    {
        assert!(
            logs.iter()
                .any(|text| text.contains("0 candidate addresses")),
            "unexpected search logs: {logs:?}"
        );
        assert!(
            logs.iter()
                .any(|text| text.contains("report complete, 0 records reported")),
            "unexpected search logs: {logs:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn find_hook_with_text_installs_direct_read_and_polls_changes() {
    let _serial = run_serial();

    static mut SEARCH_TEXT: [u16; 9] = [0x53, 0x45, 0x41, 0x52, 0x43, 0x48, 0x4d, 0x45, 0];
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    script_file_list(&pipe, &[]);

    let mut sp = SearchParam::default();
    for (index, unit) in "SEARCHME".encode_utf16().enumerate() {
        sp.text[index] = unit;
    }

    sp.codepage = 65001;
    pipe.push_host(host_frame(rpc_id::FIND_HOOK, &[struct_image(&sp)]));
    pipe.push_host(host_frame(rpc_id::DETACH, &[]));
    session.run(session.current_io().expect("attached pipe"));

    let wide = |text: &str| -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect()
    };
    let has_payload = |messages: &[Vec<u8>], text: &str| {
        let needle = wide(text);
        messages
            .iter()
            .any(|message| message.windows(needle.len()).any(|w| w == needle))
    };

    let mut logs: Vec<Vec<u8>> = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline && !has_payload(&logs, "SEARCHME") {
        logs.extend(pipe.take_written());
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let text_logs: Vec<String> = logs
        .iter()
        .filter(|m| m.len() >= 12 && frame_id(m) == rpc_id::NOTIFY_TEXT)
        .map(|m| log_text(m))
        .collect();
    assert!(
        has_payload(&logs, "SEARCHME"),
        "the DIRECT_READ hook never emitted the initial run; logs: {text_logs:?}"
    );

    unsafe {
        SEARCH_TEXT = [0x4d, 0x55, 0x54, 0x41, 0x54, 0x45, 0x44, 0x21, 0];
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline && !has_payload(&logs, "MUTATED!") {
        logs.extend(pipe.take_written());
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(
        has_payload(&logs, "MUTATED!"),
        "the DIRECT_READ hook never emitted the mutated run"
    );

    assert!(
        logs.iter().any(|message| {
            message.len() >= 12
                && frame_id(message) == rpc_id::NOTIFY_TEXT
                && log_text(message).contains("text search")
        }),
        "no text-search log on the pipe"
    );
}

#[cfg(windows)]
#[cfg(windows)]
#[test]

fn probe_callback_captures_stack_slots_and_fills_records() {
    let _serial = run_serial();

    #[inline(never)]
    extern "system" fn probe_target(
        a: usize,
        b: usize,
        c: usize,
        d: usize,
        e: usize,
        f: usize,
    ) -> usize {
        std::hint::black_box(
            a.wrapping_add(b)
                .wrapping_add(c)
                .wrapping_add(d)
                .wrapping_add(e)
                .wrapping_add(f),
        )
    }
    let target = probe_target as *const () as usize;

    let mut text = vec![0x3053u16];
    text.extend(std::iter::repeat_n(0x0030, 20));
    text.push(0);
    let text_bytes: Vec<u8> = text.iter().flat_map(|unit| unit.to_le_bytes()).collect();

    let mut search_session = crate::host::search::SearchSession::new();
    let _ = search_session.finish();
    search_session.start(crate::hookfind::RecordStore::new(64), 0);
    let hook =
        unsafe { InlineHook::install_with_context(target, crate::host::search::probe_callback) }
            .expect("probe install on the test function");
    search_session.set_active(true);
    let text_ptr = text.as_ptr() as usize;
    let _result = probe_target(
        std::hint::black_box(text_ptr),
        std::hint::black_box(2),
        std::hint::black_box(3),
        std::hint::black_box(4),
        std::hint::black_box(text_ptr),
        std::hint::black_box(6),
    );
    search_session.set_active(false);
    drop(hook);

    let store = search_session.finish().expect("probe store armed");
    search_session.cleanup();
    let found = crate::hookfind::report_pc_records(&store, 932);
    let slot = |index: i32| {
        found
            .iter()
            .find(|(hp, _)| {
                hp.address == target as u64
                    && hp.offset == index.wrapping_mul(std::mem::size_of::<usize>() as i32)
            })
            .unwrap_or_else(|| panic!("no slot-{index} record in {found:?}"))
    };

    #[cfg(target_arch = "x86_64")]
    let register_slot = -4;
    #[cfg(target_arch = "x86")]
    let register_slot = 1;
    let (_, register_captured) = slot(register_slot);
    assert_eq!(
        *register_captured, text_bytes,
        "the captured run must be the UTF-16 text"
    );

    let (hp, stack_captured) = slot(5);
    assert_eq!(
        *stack_captured, text_bytes,
        "the captured run must be the UTF-16 text"
    );
    assert_eq!(hp.codepage, 932);
    assert_eq!(
        hp.hook_type,
        (HookType::CODEC_UTF16 | HookType::USING_STRING).bits()
    );

    let mut normalized = *hp;
    normalize_found_module(&mut normalized);
    let flags = HookType::from_bits_truncate(normalized.hook_type);
    assert!(
        flags.contains(HookType::MODULE_OFFSET),
        "no MODULE_OFFSET: {flags:?}"
    );
    let name: String = normalized
        .module
        .iter()
        .take_while(|&&unit| unit != 0)
        .map(|&unit| char::from_u32(u32::from(unit)).unwrap())
        .collect();
    assert!(!name.is_empty(), "module name must be filled");
    assert_eq!(
        normalized.address,
        (target as u64).wrapping_sub(allocation_base_of(target).unwrap() as u64),
        "address must become module-relative"
    );
}

#[test]
#[cfg(windows)]
fn do_send_skips_an_unreadable_pointer_without_claiming() {
    let capture = crate::hookfind::CaptureState::new();
    let store = crate::hookfind::RecordStore::new(4);

    do_send(
        2,
        0x1400_0000,
        0x10,
        0,
        crate::hookfind::RecordTarget::Pc,
        &capture,
        &store,
    );
    assert_eq!(store.available(), 4, "no record may be claimed");
    assert!(!crate::host::search::SearchSession::new().out_of_records());
}

#[test]
#[cfg(windows)]
fn do_send_still_captures_a_readable_window() {
    let capture = crate::hookfind::CaptureState::new();
    let store = crate::hookfind::RecordStore::new(4);

    let mut text = vec![0x3053u16];
    text.extend(std::iter::repeat_n(0x0030, 20));
    text.push(0);
    let mut bytes: Vec<u8> = text.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    bytes.resize(crate::hookfind::MAX_STRING_SIZE + 1, 0);
    do_send(
        2,
        0x1400_0000,
        bytes.as_ptr() as usize,
        0,
        crate::hookfind::RecordTarget::Pc,
        &capture,
        &store,
    );
    assert_eq!(store.available(), 3, "exactly one record claimed");

    let record = store.get(1);
    assert_eq!(
        record.offset,
        (2usize * std::mem::size_of::<usize>()) as i32
    );
}

#[derive(Debug, Default)]
pub(crate) struct MemPipe {
    from_host: Mutex<VecDeque<Vec<u8>>>,
    to_host: Mutex<Vec<Vec<u8>>>,
}

impl MemPipe {
    pub(crate) fn push_host(&self, message: Vec<u8>) {
        self.from_host.lock().unwrap().push_back(message);
    }
    pub(crate) fn take_written(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.to_host.lock().unwrap())
    }
    pub(crate) fn written_count(&self) -> usize {
        self.to_host.lock().unwrap().len()
    }
}

impl PipeIo for MemPipe {
    fn read_host(&self, buf: &mut [u8]) -> Option<usize> {
        let message = self.from_host.lock().unwrap().pop_front()?;
        let count = message.len().min(buf.len());
        buf[..count].copy_from_slice(&message[..count]);
        Some(count)
    }
    fn write_hook(&self, bytes: &[u8]) -> bool {
        self.to_host.lock().unwrap().push(bytes.to_vec());
        true
    }
}

fn io_slot(pipe: &Arc<MemPipe>) -> crate::host::IoSlot {
    Arc::new(RwLock::new(Some(pipe.clone() as Arc<dyn PipeIo>)))
}

fn script_file_list(pipe: &MemPipe, names: &[&str]) {
    for name in names {
        let units: Vec<u16> = name.encode_utf16().collect();
        pipe.push_host((units.len() as u32).to_le_bytes().to_vec());
        let mut message = Vec::with_capacity(units.len() * 2);
        for &unit in &units {
            message.extend_from_slice(&unit.to_le_bytes());
        }
        pipe.push_host(message);
    }
    pipe.push_host((-1i32).to_le_bytes().to_vec());
}

fn u32_field(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn u64_field(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn session(pipe: Arc<MemPipe>) -> Arc<HostSession> {
    let session = Arc::new(HostSession::new_with(
        Some(pipe),
        Box::new(FakeModules::loaded()),
    ));
    session.hijacked.store(true, Ordering::Relaxed);
    session
}

fn as_io(pipe: Arc<MemPipe>) -> Arc<dyn PipeIo> {
    pipe
}

fn run_serial() -> std::sync::MutexGuard<'static, ()> {
    crate::install::run_serial()
}

fn raw_hook(address: u64) -> RawHookParam {
    RawHookParam {
        address,
        ..RawHookParam::default()
    }
}

#[test]
fn trigger_install_skips_existing_and_batch_duplicates() {
    let session = HostSession::new_with(None, Box::new(FakeModules::default()));
    let raw = raw_hook(0x7fff_3001);
    let config = raw_hook_to_config(&raw).unwrap();
    session.record_wire_for_test(raw.address as usize, WireHookState::new(raw));
    let candidate = HookCandidate {
        address: raw.address as usize,
        config,
    };

    let report = install_trigger_candidates_in(&session, vec![candidate, candidate]);

    assert_eq!(report.requested, 2);
    assert_eq!(report.installed, 0);
    assert_eq!(report.duplicate, 2);
    assert_eq!(report.failed, 0);
}

#[test]
fn clear_all_uses_the_lifecycle_interface() {
    let session = HostSession::new_with(None, Box::new(FakeModules::default()));
    let raw = raw_hook(0x7fff_3002);
    session.record_wire_for_test(raw.address as usize, WireHookState::new(raw));

    session.hijacked.store(true, Ordering::Relaxed);

    session.clear_all();

    assert!(session.wire_state(raw.address as usize).is_none());
    assert_eq!(session.installed_count(), 0);
    assert!(!session.hijacked.load(Ordering::Relaxed));
}

#[test]
fn failed_install_rolls_back_the_lifecycle_view() {
    let session = HostSession::new_with(None, Box::new(FakeModules::default()));
    let raw = raw_hook(1);
    let config = raw_hook_to_config(&raw).expect("test config");

    assert!(super::install_with_wire(&session, 1, config, raw).is_err());
    assert!(session.wire_state(1).is_none());
    assert_eq!(session.installed_count(), 0);
}

#[cfg(windows)]
#[test]
fn wire_line_separator_is_bounded_owned_and_removed_with_hook() {
    let mut source = [b'\\' as u16, b'n' as u16, 0];
    let mut raw = raw_hook(0x9000);
    raw.line_separator = source.as_ptr() as u64;
    let first = WireHookState::new(raw);
    assert_eq!(first.line_separator(), &[b'\\' as u16, b'n' as u16]);

    source[0] = b'x' as u16;
    assert_eq!(source[0], b'x' as u16);
    assert_eq!(first.line_separator(), &[b'\\' as u16, b'n' as u16]);

    let mut empty_raw = raw_hook(0x9001);
    let empty = [0u16];
    empty_raw.line_separator = empty.as_ptr() as u64;
    let empty_state = WireHookState::new(empty_raw);
    assert!(empty_state.line_separator().is_empty());
    let empty_effective =
        empty_state.effective_line_separator(&[b'<' as u16, b'b' as u16, b'r' as u16]);
    assert!(empty_effective.is_empty());
    let empty_state = empty_state.with_effective_line_separator(empty_effective.clone());
    assert!(std::sync::Arc::ptr_eq(
        &empty_effective,
        &empty_state.line_separator
    ));
    assert!(
        WireHookState::new(raw_hook(0x9002))
            .line_separator()
            .is_empty()
    );

    let mut invalid_raw = raw_hook(0x9004);
    invalid_raw.line_separator = (usize::MAX & !1) as u64;
    let invalid_state = WireHookState::new(invalid_raw);
    assert_eq!(
        invalid_state
            .effective_line_separator(&[b'<' as u16, b'b' as u16])
            .as_ref(),
        &[b'<' as u16, b'b' as u16]
    );

    let long = vec![b'x' as u16; MAX_WIRE_LINE_SEPARATOR_UNITS + 17];
    let mut long_raw = raw_hook(0x9003);
    long_raw.line_separator = long.as_ptr() as u64;
    assert_eq!(
        WireHookState::new(long_raw).line_separator().len(),
        MAX_WIRE_LINE_SEPARATOR_UNITS
    );

    let session = HostSession::new_with(None, Box::new(FakeModules::loaded()));
    let first_owner = first.line_separator.clone();
    session.record_wire_for_test(0x9000, first);
    assert_eq!(std::sync::Arc::strong_count(&first_owner), 3);

    session.record_wire_for_test(0x9000, WireHookState::new(empty_raw));
    assert_eq!(std::sync::Arc::strong_count(&first_owner), 1);

    remove_and_expect_notice(&session, 0x9000);
    assert!(session.wire_state(0x9000).is_none());

    let embed_host = LiveEmbedHost::new(&raw, first_owner.clone());
    assert_eq!(embed_host.line_separator(), &[b'\\' as u16, b'n' as u16]);
}

#[test]
fn handshake_exchanges_version_guid_cwd_and_files() {
    let pipe = Arc::new(MemPipe::default());
    script_file_list(&pipe, &["a.bin", "sub/b.txt"]);

    let mut files = Vec::new();
    assert!(communication_initialize(
        &as_io(pipe.clone()),
        &mut files,
        &mut |_, _| true
    ));
    assert_eq!(files, vec!["a.bin", "sub/b.txt"]);

    let written = pipe.take_written();
    assert_eq!(written.len(), 5);

    assert_eq!(written[0], vec![0u8; VERSION_WIRE_SIZE]);

    assert_eq!(written[1], COMPATIBLE_SIG_BYTES);

    let cwd_len = u32_field(&written[2], 0) as usize;
    assert!(cwd_len > 0);

    let cwd: String = written[3]
        .as_chunks::<2>()
        .0
        .iter()
        .take(cwd_len)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .map(|unit| char::from_u32(u32::from(unit)).unwrap())
        .collect();
    assert!(!cwd.is_empty());

    assert_eq!(frame_id(&written[4]), rpc_id::NOTIFY_PREPARED_OK);
    assert_eq!(
        u32_field(&written[4], offset_of!(RpcHeader, payload_size)),
        0
    );
    assert_eq!(written[4].len(), size_of::<RpcHeader>());
}

#[test]
fn handshake_stops_on_host_disconnect() {
    let pipe = Arc::new(MemPipe::default());

    let mut files = Vec::new();
    assert!(!communication_initialize(
        &as_io(pipe.clone()),
        &mut files,
        &mut |_, _| true
    ));
}

#[test]
fn run_loop_rejects_bad_hook_and_stops_on_detach() {
    let _serial = run_serial();
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    script_file_list(&pipe, &[]);

    let hp = raw_hook(0);
    pipe.push_host(host_frame(rpc_id::NEW_HOOK, &[struct_image(&hp)]));

    pipe.push_host(host_frame(rpc_id::DETACH, &[]));

    session.run(session.current_io().expect("attached pipe"));
    let written = pipe.take_written();

    assert!(written.len() >= 6);
    assert_eq!(u32_field(&written[0], 0), 0);
    assert_eq!(written[1], COMPATIBLE_SIG_BYTES);
    assert_eq!(frame_id(&written[4]), rpc_id::NOTIFY_PREPARED_OK);

    let log = written
        .iter()
        .find(|message| {
            frame_id(message) == rpc_id::NOTIFY_TEXT && log_text(message).contains("null")
        })
        .expect("bad hook rejection log");
    assert_eq!(frame_id(log), rpc_id::NOTIFY_TEXT);
    let args = log_args(log);
    assert_eq!(u32_field(args[0], 0), HostInfo::Console as u32);
    assert_eq!(u32_field(args[1], 0), 65001);
    let text = String::from_utf8_lossy(args[2]);
    assert!(text.contains("null"), "unexpected log: {text}");

    assert_eq!(pipe.written_count(), 0);
}

#[test]
fn remove_hook_without_install_is_a_noop() {
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    assert!(handle_command(
        &session,
        &as_io(pipe.clone()),
        HostCommand::RemoveHook(0x1234)
    ));
    assert!(pipe.take_written().is_empty());
}

#[test]
fn insert_pc_hooks_routes_groups_and_ignores_unknown_which() {
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    let io = as_io(pipe.clone());

    assert!(handle_command(&session, &io, HostCommand::InsertPcHooks(0)));
    let written = pipe.take_written();
    assert_eq!(written.len(), 1, "one summary log expected");
    let log = &written[0];
    assert_eq!(frame_id(log), rpc_id::NOTIFY_TEXT);
    assert_eq!(
        u32_field(frame_args(frame_payload(log))[0], 0),
        HostInfo::Console as u32
    );
    let text = log_text(log);
    assert!(
        text.contains("fallback hooks installed: 0"),
        "unexpected log: {text}"
    );

    assert!(handle_command(&session, &io, HostCommand::InsertPcHooks(1)));
    let written = pipe.take_written();
    assert_eq!(written.len(), 1);
    let text = log_text(&written[0]);
    assert!(
        text.contains("fallback hooks installed: 0"),
        "unexpected log: {text}"
    );

    assert!(handle_command(
        &session,
        &io,
        HostCommand::InsertPcHooks(99)
    ));
    assert!(pipe.take_written().is_empty());
}

#[test]
fn raw_hook_to_config_maps_codecs_offsets_and_flags() {
    let mut raw = raw_hook(0x1000);
    raw.offset = 8;
    raw.hook_type = (HookType::USING_STRING | HookType::CODEC_UTF8).bits();
    let config = raw_hook_to_config(&raw).unwrap();
    #[cfg(target_arch = "x86_64")]
    let expected_source = ExtractionSource::Stack(StackSlot::X64(X64StackSlot(1)));
    #[cfg(target_arch = "x86")]
    let expected_source = ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)));
    assert_eq!(config.extraction.source, expected_source);
    assert_eq!(config.extraction.encoding, SourceEncoding::Utf8);
    assert_eq!(
        config.extraction.read,
        TextReadOptions::null_terminated(TEXT_BUFFER_SIZE)
    );
    assert_eq!(config.split, None);
    assert_eq!(
        config.hook_param(0x1000).unwrap().offset,
        8,
        "the config round-trips the original offset"
    );

    let mut raw = raw_hook(0x2000);
    raw.offset = -80;
    raw.split = -32;
    raw.split_index = 4;
    raw.index = 0x18;
    raw.padding = 2;
    raw.length_offset = 3;
    raw.hook_type = (HookType::USING_STRING
        | HookType::CODEC_UTF16
        | HookType::USING_SPLIT
        | HookType::SPLIT_INDIRECT
        | HookType::DATA_INDIRECT)
        .bits();
    let config = raw_hook_to_config(&raw).unwrap();
    #[cfg(target_arch = "x86_64")]
    let expected_source = ExtractionSource::Register(Register::R8);
    #[cfg(target_arch = "x86")]
    let expected_source = ExtractionSource::BaseOffset(-80);
    assert_eq!(config.extraction.source, expected_source);
    assert_eq!(config.extraction.encoding, SourceEncoding::Utf16);
    assert_eq!(
        config.extraction.indirect,
        Indirection::Indirect { index: 0x18 }
    );
    assert_eq!(config.extraction.padding, 2);
    assert_eq!(
        config.extraction.length_offset,
        std::num::NonZeroI16::new(3)
    );
    assert_eq!(
        config.split,
        Some(SplitSpec {
            source: {
                #[cfg(target_arch = "x86_64")]
                {
                    ExtractionSource::Register(Register::Rcx)
                }
                #[cfg(target_arch = "x86")]
                {
                    ExtractionSource::Register(Register::Esi)
                }
            },
            indirect: Some(4),
        })
    );
    let param = config.hook_param(0x2000).unwrap();
    assert!(param.flags.contains(HookType::USING_SPLIT));
    assert_eq!(param.split_index, 4);
}

#[test]
fn raw_hook_to_config_arbitrary_and_negative_non_register_offsets() {
    let mut raw = raw_hook(0);
    raw.offset = 0x2c;
    raw.hook_type = HookType::USING_STRING.bits();
    let config = raw_hook_to_config(&raw).unwrap();
    #[cfg(target_arch = "x86_64")]
    let expected_source = ExtractionSource::BaseOffset(0x2c);
    #[cfg(target_arch = "x86")]
    let expected_source = ExtractionSource::Stack(StackSlot::X86(X86StackSlot(11)));
    assert_eq!(config.extraction.source, expected_source);

    let mut raw = raw_hook(0);
    raw.offset = -4;
    raw.hook_type = HookType::USING_STRING.bits();
    let config = raw_hook_to_config(&raw).unwrap();
    assert_eq!(config.extraction.source, ExtractionSource::BaseOffset(-4));

    let mut raw = raw_hook(0);
    raw.offset = 8;
    raw.codepage = 932;
    raw.hook_type = HookType::USING_STRING.bits();
    let config = raw_hook_to_config(&raw).unwrap();
    assert_eq!(
        config.extraction.encoding,
        SourceEncoding::Ansi { codepage: 932 }
    );
}

#[test]
fn raw_hook_to_config_single_char_modes() {
    let mut raw = raw_hook(0);
    raw.hook_type = (HookType::USING_CHAR | HookType::CODEC_UTF16).bits();
    let config = raw_hook_to_config(&raw).unwrap();
    assert_eq!(config.extraction.read.mode, TextReadMode::SingleChar);

    let mut raw = raw_hook(0);
    raw.hook_type = HookType::CODEC_UTF8.bits();
    let config = raw_hook_to_config(&raw).unwrap();
    assert_eq!(config.extraction.read.mode, TextReadMode::SingleChar);

    let mut raw = raw_hook(0);
    raw.hook_type = HookType::USING_STRING.bits();
    let config = raw_hook_to_config(&raw).unwrap();
    assert_eq!(
        config.extraction.read.mode,
        TextReadMode::NullTerminated {
            max_units: TEXT_BUFFER_SIZE
        }
    );
}

#[test]
fn raw_hook_to_config_rejects_unported_runtimes() {
    let mut raw = raw_hook(0);
    raw.hook_type = HookType::USING_STRING.bits();
    assert!(raw_hook_to_config(&raw).is_ok());

    raw.jittype = JitType::RPCS3;
    assert_eq!(
        raw_hook_to_config(&raw),
        Err(HostHookError::EmulatorJit(JitType::RPCS3))
    );
    raw.jittype = JitType::PC;

    raw.hook_type = (HookType::USING_STRING | HookType::CSHARP_STRING).bits();
    assert_eq!(raw_hook_to_config(&raw), Err(HostHookError::CSharpString));
    raw.hook_type = (HookType::USING_STRING | HookType::DIRECT_READ).bits();
    let config = raw_hook_to_config(&raw).expect("DIRECT_READ hooks are live");
    assert!(config.is_direct_read());
    assert_eq!(config.extraction.source, ExtractionSource::DirectRead);

    raw.hook_type = (HookType::USING_STRING | HookType::HOOK_RETURN).bits();
    let config = raw_hook_to_config(&raw).expect("HOOK_RETURN is live");
    assert!(config.hook_type.contains(HookType::HOOK_RETURN));
    raw.hook_type = (HookType::USING_STRING | HookType::BREAK_POINT).bits();
    let config = raw_hook_to_config(&raw).expect("BREAK_POINT is live");
    assert!(config.hook_type.contains(HookType::BREAK_POINT));
    raw.hook_type = HookType::USING_STRING.bits();

    raw.filter_fun = 0x1234;
    assert_eq!(
        raw_hook_to_config(&raw),
        Err(HostHookError::ForeignCallbacks)
    );
    raw.filter_fun = 0;

    raw.embed_fun = 0x1234;
    assert_eq!(raw_hook_to_config(&raw), Err(HostHookError::EmbedCallbacks));
}

#[test]
fn resolve_hook_address_applies_module_and_function_flags() {
    let modules = FakeModules::loaded();

    let raw = raw_hook(0x7777);
    assert_eq!(resolve_hook_address(&raw, &modules), Some(0x7777));

    let mut raw = raw_hook(0x100);
    raw.hook_type = HookType::MODULE_OFFSET.bits();
    raw.module = {
        let mut module = [0u16; 120];
        for (i, unit) in "game.dll".encode_utf16().enumerate() {
            module[i] = unit;
        }
        module
    };
    assert_eq!(
        resolve_hook_address(&raw, &modules),
        Some(modules.base + 0x100)
    );

    let mut raw = raw_hook(0x8);
    raw.hook_type = (HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET).bits();
    raw.module[..8].copy_from_slice(&[103, 97, 109, 101, 46, 100, 108, 108]);
    raw.function[..9].copy_from_slice(b"GameFunc\0");
    assert_eq!(
        resolve_hook_address(&raw, &modules),
        Some(0x1234 + 0x8),
        "getasbaddr adds the export address only, never the module base"
    );

    let mut raw = raw_hook(0x8);
    raw.hook_type = (HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET).bits();
    raw.module[..8].copy_from_slice(&[103, 97, 109, 101, 46, 100, 108, 108]);
    raw.function[..3].copy_from_slice(b"42\0");
    assert_eq!(resolve_hook_address(&raw, &modules), Some(0x5678 + 0x8));

    let mut raw = raw_hook(0x100);
    raw.hook_type = HookType::MODULE_OFFSET.bits();
    raw.module[..5].copy_from_slice(&[110, 111, 112, 101, 0]);
    assert_eq!(resolve_hook_address(&raw, &modules), None);
}

#[test]
fn parse_ordinal_matches_stoi_semantics() {
    assert_eq!(parse_ordinal(b"42"), Some(42));
    assert_eq!(parse_ordinal(b"  +7"), Some(7));
    assert_eq!(parse_ordinal(b"-3"), None);
    assert_eq!(parse_ordinal(b"GameFunc"), None);
    assert_eq!(parse_ordinal(b""), None);
    assert_eq!(parse_ordinal(b"12345678901"), None);
    assert_eq!(parse_ordinal(b"65535"), Some(u16::MAX));
    assert_eq!(parse_ordinal(b"65536"), None);
}

#[test]
fn every_pc_fallback_hook_converts_to_a_config() {
    for def in crate::pchooks::GDI_HOOKS
        .iter()
        .chain(crate::pchooks::GDI_PLUS_HOOKS)
        .chain(crate::pchooks::OTHER_HOOKS)
    {
        let converted = raw_hook_to_config(&def.to_raw_hook_param());
        assert!(converted.is_ok(), "{}: {converted:?}", def.function);
    }
}

#[test]
fn raw_hook_to_config_rejects_unbounded_stack_offsets() {
    let mut raw = raw_hook(0);
    raw.offset = 0x1001;
    assert_eq!(
        raw_hook_to_config(&raw),
        Err(HostHookError::InvalidStackOffset)
    );

    let mut raw = raw_hook(0);
    raw.hook_type = HookType::USING_STRING.bits();
    raw.length_offset = -1;
    assert_eq!(
        raw_hook_to_config(&raw),
        Err(HostHookError::InvalidStackOffset)
    );
}

#[test]
fn pipe_text_sink_serializes_wire_message() {
    let pipe = Arc::new(MemPipe::default());
    let wire: Arc<RwLock<HashMap<usize, WireHookState>>> = Arc::new(RwLock::new(HashMap::new()));
    let mut raw = raw_hook(0x1234);
    raw.hook_type = (HookType::USING_STRING | HookType::CODEC_UTF16).bits();
    wire.write()
        .unwrap()
        .insert(0x1234, WireHookState::new(raw));
    wire.write()
        .unwrap()
        .get_mut(&0x1234)
        .unwrap()
        .detected_codepage = 936;

    let sink = PipeTextSink::new(io_slot(&pipe), wire, 4321);
    let payload = "hello".encode_utf16().collect::<Vec<_>>();
    let event = TextEvent::new(
        crate::text::HookIdentity::new(1, 0x1234),
        crate::text::TextContext {
            thread_id: None,
            instruction_pointer: 0x2000,
            stack_pointer: 0x3000,
            retn: 0x4000,
            split: Some(7),
        },
        crate::text::TextBuffer::from_utf8("hello".as_bytes(), TextReadOptions::length(5)).unwrap(),
        payload.iter().flat_map(|unit| unit.to_le_bytes()).collect(),
    );
    sink.send(event).unwrap();

    let written = pipe.take_written();
    assert_eq!(written.len(), 1);
    let message = &written[0];
    let expected_payload: Vec<u8> = payload.iter().flat_map(|unit| unit.to_le_bytes()).collect();

    assert_eq!(frame_id(message), rpc_id::OUTPUT_TEXT);
    let image_len = u32_field(message, size_of::<RpcHeader>()) as usize;
    assert_eq!(
        image_len,
        size_of::<TextOutputHeader>() + expected_payload.len()
    );

    let image = RPC_BLOB_PREFIX;
    assert_eq!(
        u32_field(message, image + offset_of!(TextOutputHeader, tp)),
        4321
    );
    assert_eq!(
        u64_field(
            message,
            image + offset_of!(TextOutputHeader, tp) + offset_of!(ThreadParam, addr)
        ),
        0x1234
    );
    assert_eq!(
        u64_field(
            message,
            image + offset_of!(TextOutputHeader, tp) + offset_of!(ThreadParam, ctx)
        ),
        0x4000,
        "ctx = retn"
    );
    assert_eq!(
        u64_field(
            message,
            image + offset_of!(TextOutputHeader, tp) + offset_of!(ThreadParam, ctx2)
        ),
        7,
        "ctx2 = split"
    );

    let hp_base = image + offset_of!(TextOutputHeader, hp);
    assert_eq!(
        u64_field(message, hp_base + offset_of!(RawHookParam, address)),
        0x1234
    );
    assert_eq!(
        u32_field(
            message,
            hp_base + offset_of!(RawHookParam, detected_codepage)
        ),
        936
    );
    assert_eq!(
        u64_field(message, image + offset_of!(TextOutputHeader, kind)),
        raw.hook_type
    );
    assert_eq!(
        &message[image + size_of::<TextOutputHeader>()..],
        &expected_payload[..]
    );
}

#[test]
fn pipe_text_sink_drops_events_for_removed_hooks() {
    let pipe = Arc::new(MemPipe::default());
    let wire: Arc<RwLock<HashMap<usize, WireHookState>>> = Arc::new(RwLock::new(HashMap::new()));
    let sink = PipeTextSink::new(io_slot(&pipe), wire, 1);
    let event = TextEvent::new(
        crate::text::HookIdentity::new(1, 0x9999),
        crate::text::TextContext::default(),
        crate::text::TextBuffer::from_utf8(b"x", TextReadOptions::length(1)).unwrap(),
        b"x".to_vec(),
    );
    sink.send(event).unwrap();
    assert!(pipe.take_written().is_empty());
}

#[test]
fn host_log_writes_console_notification() {
    let pipe = Arc::new(MemPipe::default());
    host_log(&as_io(pipe.clone()), HostInfo::Warning, b"boom");
    let written = pipe.take_written();
    assert_eq!(written.len(), 1);
    let notif = &written[0];

    assert_eq!(frame_id(notif), rpc_id::NOTIFY_TEXT);
    let args = frame_args(frame_payload(notif));
    assert_eq!(args.len(), 3);
    assert_eq!(u32_field(args[0], 0), HostInfo::Warning as u32);
    assert_eq!(u32_field(args[1], 0), CP_UTF8);

    assert_eq!(args[2], b"boom");
}

#[test]
fn check_files_survives_the_collecting_connection() {
    let _serial = run_serial();

    let before = check_files().len();
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    script_file_list(&pipe, &["x.y", "z/w.arc"]);
    pipe.push_host(host_frame(rpc_id::DETACH, &[]));
    session.run(session.current_io().expect("attached pipe"));
    let files = check_files();
    assert_eq!(&files[before..], &["x.y", "z/w.arc"]);
}

#[cfg(windows)]
#[test]
fn queryrelativeret_relativizes_live_addresses() {
    use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQuery};

    let address = super::queryrelativeret as *const () as usize;
    let mut info = unsafe { std::mem::zeroed() };
    let len = unsafe {
        VirtualQuery(
            address as *const _,
            &raw mut info,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    assert_ne!(len, 0, "test function must be mapped");
    let expected = address - info.AllocationBase as usize;
    assert!(expected < address);
    let first = super::queryrelativeret(address);
    assert_eq!(first, expected);

    assert_eq!(super::queryrelativeret(address), expected);

    assert_eq!(super::queryrelativeret(0x1), 0x1);
}

#[cfg(windows)]
#[test]
fn install_success_notifies_with_generated_hookcode() {
    let _serial = run_serial();

    extern "system" fn wire_target(_: *const u16) -> usize {
        0
    }
    let target = std::hint::black_box(wire_target as *const () as usize);
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    let config = HookConfig {
        architecture: Architecture::host(),
        name: "UserHook1",
        hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF16),
        extraction: crate::engine::config::ExtractionSpec {
            source: crate::engine::config::ExtractionSource::Register(Register::Rcx),
            encoding: crate::engine::config::SourceEncoding::Utf16,
            read: TextReadOptions::null_terminated(4096),
            indirect: crate::engine::config::Indirection::Direct,
            length_offset: None,
            padding: 0,
        },
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    };
    let raw = crate::params::RawHookParam {
        address: target as u64,
        offset: -80,
        hook_type: (HookType::USING_STRING | HookType::CODEC_UTF16).bits(),
        ..crate::params::RawHookParam::default()
    };
    let _id = super::install_with_wire(&session, target, config, raw).expect("install");
    let written = pipe.take_written();
    assert_eq!(written.len(), 1, "NotifyHookInserting expected");
    let notif = &written[0];

    assert_eq!(frame_id(notif), rpc_id::NOTIFY_HOOK_INSERTING);
    let args = frame_args(frame_payload(notif));
    assert_eq!(args.len(), 2);
    assert_eq!(
        u64_field(args[0], 0),
        target as u64,
        "the address rides as the first u64 argument"
    );

    let hookcode_arg = args[1];
    assert_eq!(hookcode_arg.len() % 2, 0, "whole UTF-16 units");
    let units: Vec<u16> = hookcode_arg
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let code = String::from_utf16_lossy(&units);
    assert!(code.starts_with("HQ-4C@"), "unexpected hookcode: {code}");
    assert!(code.contains(':'), "expected module-relative: {code}");
    assert_eq!(session.installed_count(), 1);
    remove_and_expect_notice(&session, target);
    assert_eq!(session.installed_count(), 0);
    assert!(session.wire_state(target).is_none());
    restore_removed_hooks(&session, &as_io(pipe.clone()));
    assert_eq!(session.installed_count(), 1);
    assert!(session.wire_state(target).is_some());
    remove_and_expect_notice(&session, target);
}

#[cfg(windows)]
#[test]
fn direct_registry_remove_clears_the_lifecycle_view() {
    let _serial = run_serial();
    extern "system" fn registry_target(_: *const u16) -> usize {
        0
    }
    let target = std::hint::black_box(registry_target as *const () as usize);
    let session = session(Arc::new(MemPipe::default()));
    let raw = raw_hook(target as u64);
    let config = raw_hook_to_config(&raw).expect("test config");
    let id = super::install_with_wire(&session, target, config, raw).expect("install");

    assert!(session.wire_state(target).is_some());
    session
        .registry_for_test()
        .lock()
        .expect("registry poisoned")
        .remove(id)
        .expect("direct registry remove");

    assert_eq!(session.installed_count(), 0);
    assert!(session.wire_state(target).is_none());
    assert!(session.wire_state(target).is_none());
}

#[test]
fn new_hook_renames_and_replaces_at_same_address() {
    let _serial = run_serial();
    extern "system" fn replace_target(_: *const u16) -> usize {
        0
    }
    let target = replace_target as *const () as usize;
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    script_file_list(&pipe, &[]);

    let mut hp = raw_hook(target as u64);
    hp.offset = -80;
    hp.hook_type = (HookType::USING_STRING | HookType::CODEC_UTF16).bits();
    hp.name[..9].copy_from_slice(b"HOSTNAME\0");
    pipe.push_host(host_frame(rpc_id::NEW_HOOK, &[struct_image(&hp)]));

    pipe.push_host(host_frame(rpc_id::NEW_HOOK, &[struct_image(&hp)]));
    pipe.push_host(host_frame(rpc_id::DETACH, &[]));
    session.run(session.current_io().expect("attached pipe"));

    let logs: Vec<String> = pipe
        .take_written()
        .iter()
        .filter(|m| m.len() >= 12 && frame_id(m) == rpc_id::NOTIFY_TEXT)
        .map(|m| log_text(m))
        .collect();
    assert_eq!(
        session.installed_count(),
        1,
        "the second insert must replace the first; logs: {logs:?}"
    );
    let wire_name = session.wire_state(target).expect("wire state").raw;
    let name = String::from_utf8_lossy(
        &wire_name.name[..wire_name.name.iter().position(|&b| b == 0).unwrap()],
    )
    .into_owned();
    assert!(
        name.starts_with("UserHook"),
        "host-issued names must be replaced by UserHook<N>: {name}"
    );
}

#[test]
fn check_files_accumulate_across_connections() {
    let _serial = run_serial();
    let before = check_files().len();
    for names in [&["c.1"][..], &["d.2", "e.3"][..]] {
        let pipe = Arc::new(MemPipe::default());
        let session = session(pipe.clone());
        script_file_list(&pipe, names);
        pipe.push_host(host_frame(rpc_id::DETACH, &[]));
        session.run(session.current_io().expect("attached pipe"));
    }
    let files = check_files();
    assert_eq!(
        &files[before..],
        &["c.1", "d.2", "e.3"],
        "lists must accumulate across connections"
    );
}

#[test]
fn host_log_truncates_to_message_size() {
    let pipe = Arc::new(MemPipe::default());
    let long = vec![b'x'; MESSAGE_SIZE + 100];
    host_log(&as_io(pipe.clone()), HostInfo::Console, &long);
    let written = pipe.take_written();
    assert_eq!(written.len(), 1);
    let args = log_args(&written[0]);
    assert_eq!(args[2].len(), MESSAGE_SIZE, "log must clamp at 500 bytes");
}

#[test]
fn i18n_exchange_sends_keys_pumps_commands_and_stores_translations() {
    let _serial = run_serial();
    i18n_clear();

    struct ClearOnDrop;
    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            i18n_clear();
        }
    }
    let _guard = ClearOnDrop;
    i18n_register_default(lang_key::INSERTING_HOOK, b"Inserting hook");
    i18n_register_default(lang_key::TOO_MANY_HOOKS, b"Too many hooks");

    let pipe = Arc::new(MemPipe::default());

    script_file_list(&pipe, &[]);
    let respond = |key: i32, text: &str| {
        crate::protocol::rpc_frame(rpc_id::RESPOND_I18N, &[&key.to_le_bytes(), text.as_bytes()])
            .unwrap()
    };

    pipe.push_host(respond(lang_key::INSERTING_HOOK, "フック挿入中"));
    pipe.push_host(respond(lang_key::TOO_MANY_HOOKS, "フック多すぎ"));
    let mut files = Vec::new();
    assert!(communication_initialize(
        &as_io(pipe.clone()),
        &mut files,
        &mut |_io, command| {
            if let HostCommand::RespondI18n { lang_key, result } = command {
                store_i18n_response(lang_key, result);
            }
            true
        }
    ));

    let written = pipe.take_written();

    assert_eq!(written.len(), 7);
    let request_keys: Vec<i32> = written[4..6]
        .iter()
        .map(|frame| u32_field(frame_payload(frame), 4) as i32)
        .collect();
    assert_eq!(
        request_keys,
        vec![lang_key::INSERTING_HOOK, lang_key::TOO_MANY_HOOKS],
        "one RequestI18N per registered key"
    );

    let first_default = frame_args(frame_payload(&written[4]))[1];
    assert_eq!(first_default, b"Inserting hook");

    assert_eq!(frame_id(&written[6]), rpc_id::NOTIFY_PREPARED_OK);

    assert_eq!(
        tr(lang_key::INSERTING_HOOK),
        "フック挿入中".as_bytes().to_vec()
    );
    assert_eq!(
        tr(lang_key::TOO_MANY_HOOKS),
        "フック多すぎ".as_bytes().to_vec()
    );

    store_i18n_response(lang_key::INSERTING_HOOK, Vec::new());
    assert_eq!(
        tr(lang_key::INSERTING_HOOK),
        "フック挿入中".as_bytes().to_vec(),
        "the empty response must not overwrite"
    );

    let pipe2 = Arc::new(MemPipe::default());
    pipe2.push_host(respond(lang_key::INSERTING_HOOK, "x"));
    pipe2.push_host(respond(lang_key::TOO_MANY_HOOKS, "y"));
    let session = session(pipe2.clone());
    assert!(handle_command(
        &session,
        &as_io(pipe2.clone()),
        HostCommand::QueryI18n
    ));
    let resent = pipe2.take_written();
    assert_eq!(resent.len(), 2);
    assert_eq!(frame_id(&resent[0]), rpc_id::REQUEST_I18N);
    assert_eq!(frame_id(&resent[1]), rpc_id::REQUEST_I18N);
    assert_eq!(tr(lang_key::INSERTING_HOOK), b"x".to_vec());
}

#[cfg(windows)]
#[test]
fn emulator_hooks_queue_until_the_jit_map_flushes_them() {
    let _serial = run_serial();
    clear_delay_insert();
    jit_addr_clear();
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    register_live_session(&session);
    script_file_list(&pipe, &[]);

    let mut hp = RawHookParam {
        jittype: JitType::RPCS3,
        emu_addr: 0xdead_beef,
        hook_type: HookType::USING_STRING.bits(),
        ..RawHookParam::default()
    };
    set_raw_name(&mut hp, "RPCS3User".to_string());
    pipe.push_host(host_frame(rpc_id::NEW_HOOK, &[struct_image(&hp)]));
    pipe.push_host(host_frame(rpc_id::DETACH, &[]));
    session.run(session.current_io().expect("attached pipe"));

    let queued = delay_insert_snapshot();
    assert_eq!(queued.len(), 1, "the hook must wait in delayinserthook");
    assert_eq!(queued[0].0, 0xdead_beef);
    assert!(queued[0].1.starts_with("UserHook"), "{:?}", queued[0]);
    assert_eq!(session.installed_count(), 0);

    jit_addr_addr(0xdead_beef, 0x7000, JitType::RPCS3);
    assert!(
        delay_insert_snapshot().is_empty(),
        "the queue entry must be flushed"
    );
    assert_eq!(
        session.installed_count(),
        0,
        "the flushed non-PC install still ends at the documented JIT rejection"
    );

    jit_addr_clear();
    assert!(jit_hp_record_addresses().is_empty());
    clear_delay_insert();
}

#[cfg(windows)]
#[test]
fn emu_addr_installs_are_recorded_and_erased_on_remove() {
    use crate::backend::HookError;
    let _serial = run_serial();
    jit_addr_clear();
    extern "system" fn record_target(_: *const u16) -> usize {
        0
    }
    let target = record_target as *const () as usize;
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());

    let mut raw = raw_hook(target as u64);
    raw.offset = -80;
    raw.hook_type = (HookType::USING_STRING | HookType::CODEC_UTF16).bits();
    raw.emu_addr = 0x1234;
    let config = raw_hook_to_config(&raw).unwrap();
    let _id = super::install_with_wire(&session, target, config, raw)
        .map_err(|e: HookError| e.to_string())
        .expect("install");

    assert_eq!(
        jit_hp_record_addresses(),
        vec![target as u64],
        "the %08X => %p record must be appended"
    );

    remove_hook(&session, &as_io(pipe.clone()), target);
    assert!(jit_hp_record_addresses().is_empty(), "Clear must erase");
    crate::install::uninstall_candidate(target);
}

#[test]
fn send_error_latches_once_per_hook() {
    let first = note_extraction_failure(0xbeef_0001, "HookA");
    let second = note_extraction_failure(0xbeef_0001, "HookA");
    let other = note_extraction_failure(0xbeef_0002, "HookB");
    assert!(first, "first failure reports");
    assert!(!second, "second failure on the same hook must be silent");
    assert!(other, "a different hook latches separately");

    SEND_ERROR_LATCHED.lock().unwrap().clear();
}

#[test]
fn direct_read_stop_does_not_wait_for_a_busy_reader() {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let _ = wait.recv();
    });
    let wake = Arc::new(PollWake::new());
    let mut hook = DirectReadHook::new(0x1000, wake.clone(), handle);

    let started = std::time::Instant::now();
    hook.stop();
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
    assert!(wake.is_stopped());
    drop(release);
}

#[test]
fn a_busy_hook_keeps_its_state_until_removal_succeeds() {
    let _serial = run_serial();
    extern "system" fn busy_target(_: *const u16) -> usize {
        0
    }
    let target = std::hint::black_box(busy_target as *const () as usize);
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    let raw = raw_hook(target as u64);
    let config = raw_hook_to_config(&raw).expect("test config");
    super::install_with_wire(&session, target, config, raw).expect("install");
    pipe.take_written();

    let (entered, inside) = std::sync::mpsc::channel::<()>();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let caller = std::thread::spawn(move || {
        let guard = crate::backend::inline::begin_dispatch(target);
        assert!(guard.is_some());
        entered.send(()).unwrap();
        let _ = wait.recv();
    });
    inside.recv().unwrap();

    remove_hook(&session, &as_io(pipe.clone()), target);
    assert_eq!(session.installed_count(), 1);
    assert!(session.wire_state(target).is_some());
    let removed_notices = |messages: &[Vec<u8>]| {
        messages
            .iter()
            .filter(|message| frame_id(message) == rpc_id::NOTIFY_HOOK_REMOVED)
            .count()
    };
    assert_eq!(removed_notices(&pipe.take_written()), 0);

    drop(release);
    caller.join().unwrap();
    remove_hook(&session, &as_io(pipe.clone()), target);
    assert_eq!(session.installed_count(), 0);
    assert!(session.wire_state(target).is_none());
    assert_eq!(removed_notices(&pipe.take_written()), 1);
}

fn remove_and_expect_notice(session: &HostSession, address: usize) {
    let mut noticed = false;
    session
        .lifecycle
        .remove(address, |_| noticed = true)
        .expect("removal");
    assert!(noticed);
}

#[test]
fn a_removal_is_announced_before_the_address_can_be_used_again() {
    let session = session(Arc::new(MemPipe::default()));
    session.record_wire_for_test(0x9100, WireHookState::new(raw_hook(0x9100)));
    session
        .lifecycle
        .remove(0x9100, |_| {
            assert!(session.lifecycle.install_gate.try_lock().is_err());
        })
        .expect("removal");
}

#[test]
fn frames_go_to_a_new_host_only_after_the_handshake() {
    struct WatchedPipe {
        pipe: MemPipe,
        session: std::sync::OnceLock<std::sync::Weak<HostSession>>,
        early: AtomicBool,
    }
    impl PipeIo for WatchedPipe {
        fn read_host(&self, buf: &mut [u8]) -> Option<usize> {
            self.pipe.read_host(buf)
        }

        fn write_hook(&self, bytes: &[u8]) -> bool {
            let handshake = bytes == [0u8; crate::protocol::VERSION_WIRE_SIZE]
                || bytes == crate::protocol::COMPATIBLE_SIG_BYTES
                || crate::protocol::notify_prepared_ok().is_some_and(|frame| frame == bytes);
            let session = self.session.get().and_then(std::sync::Weak::upgrade);
            if handshake && session.is_some_and(|session| session.current_io().is_some()) {
                self.early.store(true, Ordering::SeqCst);
            }
            self.pipe.write_hook(bytes)
        }
    }

    let _serial = run_serial();
    let pipe = MemPipe::default();
    script_file_list(&pipe, &[]);
    pipe.push_host(host_frame(rpc_id::DETACH, &[]));
    let session = Arc::new(HostSession::new_with(None, Box::new(WinModuleResolver)));
    let watched = Arc::new(WatchedPipe {
        pipe,
        session: std::sync::OnceLock::new(),
        early: AtomicBool::new(false),
    });
    watched.session.set(Arc::downgrade(&session)).unwrap();
    session.run(watched.clone());
    assert!(!watched.early.load(Ordering::SeqCst));
    assert!(session.current_io().is_some());
}

#[test]
fn a_translation_is_not_asked_for_after_its_deadline() {
    let slot = super::embed::TranslationSlot::new();
    assert!(slot.take_before(std::time::Instant::now()).is_none());
    assert!(
        slot.take_before(std::time::Instant::now() + std::time::Duration::from_secs(10))
            .is_some()
    );
}

#[test]
fn an_unopened_answer_event_is_reported() {
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let raw = raw_hook(0x9300);
    let mut host = LiveEmbedHost::new(&raw, Arc::from(&[][..]));
    let payload: Vec<u8> = "taken name"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let name = crate::embed::notify_event_name_for(&host, &payload).expect("event name");
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let other = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
    assert!(!other.is_null());
    assert!(!host.open_notify_event(&payload));
    unsafe { windows_sys::Win32::Foundation::CloseHandle(other) };
    assert!(host.open_notify_event(&payload));
}

#[test]
fn a_reader_stopped_by_a_replacement_does_not_remove_the_new_hook() {
    let session = session(Arc::new(MemPipe::default()));
    session.record_wire_for_test(0x9100, WireHookState::new(raw_hook(0x9100)));
    let wake = PollWake::new();
    wake.signal();
    session
        .lifecycle
        .remove_failed_reader(0x9100, &wake, |_| panic!("the new hook was removed"))
        .expect("nothing to remove");
    assert!(session.wire_state(0x9100).is_some());
}

#[test]
fn only_one_thread_holds_the_shared_translation() {
    let slot = super::embed::TranslationSlot::new();
    let soon = || std::time::Instant::now() + std::time::Duration::from_millis(30);
    let first = slot.take_before(soon()).expect("free slot");
    assert!(slot.take_before(soon()).is_none());
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            slot.take_before(std::time::Instant::now() + std::time::Duration::from_secs(10))
                .is_some()
        });
        drop(first);
        assert!(waiter.join().unwrap());
    });
    assert!(slot.take_before(soon()).is_some());
}

#[test]
fn an_answer_before_the_wait_is_not_lost() {
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent};
    let raw = raw_hook(0x9200);
    let mut host = LiveEmbedHost::new(&raw, Arc::from(&[][..]));
    let payload: Vec<u8> = "answer".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let name = crate::embed::notify_event_name_for(&host, &payload).expect("event name");
    assert!(host.open_notify_event(&payload));

    const EVENT_MODIFY_STATE: u32 = 2;
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let answer = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, wide.as_ptr()) };
    assert!(
        !answer.is_null(),
        "the event must exist before the text is sent"
    );
    unsafe {
        SetEvent(answer);
        windows_sys::Win32::Foundation::CloseHandle(answer);
    }
    assert!(host.wait_event(&name, 0));
    assert!(!host.wait_event(&name, 0));
}

#[test]
fn inline_disable_restores_bytes_and_keeps_trampoline_owned() {
    #[inline(never)]
    extern "system" fn disable_target(x: usize) -> usize {
        x.wrapping_add(1)
    }
    let target = disable_target as *const () as usize;
    unsafe {
        let mut hook =
            InlineHook::install_with_context(target, crate::host::search::probe_callback)
                .expect("probe install");
        assert!(hook.is_active());
        assert!(!hook.is_disabled());
        hook.disable().expect("disable");
        assert!(hook.is_active(), "disable keeps ownership");
        assert!(hook.is_disabled());

        assert_eq!(disable_target(41), 42);
        drop(hook);
    }
}

#[cfg(windows)]
#[test]
fn break_point_params_install_through_the_veh_backend() {
    let _serial = run_serial();
    extern "system" fn veh_target(_: *const u16) -> usize {
        0
    }
    let target = veh_target as *const () as usize;
    let pipe = Arc::new(MemPipe::default());
    let session = session(pipe.clone());
    script_file_list(&pipe, &[]);

    let mut raw = raw_hook(target as u64);
    raw.offset = -80;
    raw.hook_type = (HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::BREAK_POINT).bits();
    pipe.push_host(host_frame(rpc_id::NEW_HOOK, &[struct_image(&raw)]));
    pipe.push_host(host_frame(rpc_id::DETACH, &[]));
    session.run(session.current_io().expect("attached pipe"));

    let logs: Vec<String> = pipe
        .take_written()
        .iter()
        .filter(|m| m.len() >= 12 && frame_id(m) == rpc_id::NOTIFY_TEXT)
        .map(|m| log_text(m))
        .collect();
    assert_eq!(
        session.installed_count(),
        1,
        "the second insert must replace the first; logs: {logs:?}"
    );
    assert_eq!(
        session.installed_count(),
        1,
        "the second insert must replace the first; logs: {logs:?}"
    );
    assert_eq!(
        session.kind_for_test(HookId::from_raw(1)),
        Some(crate::registry::HookKind::Breakpoint),
        "BREAK_POINT params take the VEH backend"
    );

    remove_hook(&session, &as_io(pipe), target);
    assert_eq!(session.installed_count(), 0);
}

#[test]
fn embed_able_flag_follows_the_embed_plan_on_the_wire_kind() {
    let pipe = Arc::new(MemPipe::default());
    let wire: Arc<RwLock<HashMap<usize, WireHookState>>> = Arc::new(RwLock::new(HashMap::new()));
    let flags = HookType::USING_STRING
        | HookType::CODEC_UTF16
        | HookType::EMBED_ABLE
        | HookType::EMBED_AFTER_OVERWRITE;
    let mut raw = raw_hook(0x4321);
    raw.hook_type = flags.bits();
    wire.write()
        .unwrap()
        .insert(0x4321, WireHookState::new(raw));
    let sink = PipeTextSink::new(io_slot(&pipe), wire, 1);

    let make_event = |payload_bytes: Vec<u8>| {
        TextEvent::new(
            crate::text::HookIdentity::new(1, 0x4321),
            crate::text::TextContext::default(),
            crate::text::TextBuffer::from_utf8(b"x", TextReadOptions::length(1)).unwrap(),
            payload_bytes,
        )
    };

    sink.send(make_event(vec![0x41, 0x00])).unwrap();

    let long_payload: Vec<u8> = [0x3042u16, 0x3044]
        .iter()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    sink.send(make_event(long_payload)).unwrap();

    let written = pipe.take_written();
    assert_eq!(written.len(), 2);
    let kinds: Vec<u64> = written
        .iter()
        .map(|message| {
            u64_field(
                message,
                RPC_BLOB_PREFIX + offset_of!(TextOutputHeader, kind),
            )
        })
        .collect();
    assert_eq!(
        kinds[0] & HookType::EMBED_ABLE.bits(),
        0,
        "too-short runs drop EMBED_ABLE on the wire"
    );
    assert_ne!(
        kinds[1] & HookType::EMBED_ABLE.bits(),
        0,
        "fresh long runs keep EMBED_ABLE"
    );
}

#[test]
fn embed_able_flag_is_dropped_without_a_write_back_path() {
    let pipe = Arc::new(MemPipe::default());
    let wire: Arc<RwLock<HashMap<usize, WireHookState>>> = Arc::new(RwLock::new(HashMap::new()));
    let flags = HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::EMBED_ABLE;
    let mut raw = raw_hook(0x4321);
    raw.hook_type = flags.bits();
    wire.write()
        .unwrap()
        .insert(0x4321, WireHookState::new(raw));
    let sink = PipeTextSink::new(io_slot(&pipe), wire, 1);

    let long_payload: Vec<u8> = [0x3042u16, 0x3044]
        .iter()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    sink.send(TextEvent::new(
        crate::text::HookIdentity::new(1, 0x4321),
        crate::text::TextContext::default(),
        crate::text::TextBuffer::from_utf8(b"x", TextReadOptions::length(1)).unwrap(),
        long_payload,
    ))
    .unwrap();

    let written = pipe.take_written();
    assert_eq!(written.len(), 1);
    let kind = u64_field(
        &written[0],
        RPC_BLOB_PREFIX + offset_of!(TextOutputHeader, kind),
    );
    assert_eq!(
        kind & HookType::EMBED_ABLE.bits(),
        0,
        "no write-back path never keeps EMBED_ABLE, even for a long run"
    );
}

#[cfg(windows)]
#[test]
fn search_method_3_resolves_a_shared_memory_address_list() {
    use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_ALL_ACCESS, MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile,
    };
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "LUNA_HOOK_RS_SEARCH3_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, AtomicOrdering::Relaxed)
    );
    let mut name_wide: Vec<u16> = name.encode_utf16().collect();
    name_wide.push(0);

    let text = format!(
        "1400\n1401:{}:{}:\nGGGG\nnonexistent.dll:Unresolved\n",
        "kernel32.dll", "GetTickCount"
    );

    let text = text.replace(":GetTickCount:\n", ":GetTickCount\n");
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    let size = units.len() * 2;
    let mapping = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null_mut(),
            PAGE_READWRITE,
            0,
            size as u32,
            name_wide.as_ptr(),
        )
    };
    assert!(!mapping.is_null(), "CreateFileMappingW failed");
    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, size as usize) };
    assert!(!view.Value.is_null());
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), view.Value as *mut u16, units.len());
        UnmapViewOfFile(view);
    }

    let mut sp = SearchParam {
        search_method: 3,
        share_mem_size: size as u64,
        ..SearchParam::default()
    };
    let name_units: Vec<u16> = name.encode_utf16().collect();
    let take = name_units.len().min(sp.share_mem_name.len() - 1);
    sp.share_mem_name[..take].copy_from_slice(&name_units[..take]);

    let logs = std::cell::RefCell::new(Vec::new());
    let resolved =
        super::shared_mem_address_list(&sp, &|message| logs.borrow_mut().push(message.to_string()));
    assert_eq!(resolved.len(), 2, "logs: {logs:?}");
    assert_eq!(resolved[0], 0x1400, "bare hex resolves to itself");
    assert_ne!(
        resolved[1], 0x1000,
        "GetTickCount must resolve past the 0x1401 base"
    );
    assert!(
        logs.borrow()
            .iter()
            .any(|line| line.contains("2 candidate addresses")),
        "logs: {logs:?}"
    );
    unsafe { CloseHandle(mapping) };
}

#[test]
#[cfg(windows)]
fn an_empty_module_name_resolves_to_the_main_module() {
    let main = WinModuleResolver.module_base(&[]);
    assert!(main.is_some(), "the main module must resolve");

    let ntdll: Vec<u16> = "ntdll.dll".encode_utf16().collect();
    assert_ne!(
        WinModuleResolver.module_base(&ntdll),
        main,
        "a named module must not collapse onto the main one"
    );

    let missing: Vec<u16> = "no-such-module.dll".encode_utf16().collect();
    assert_eq!(WinModuleResolver.module_base(&missing), None);
}

#[test]
fn an_inline_install_keeps_the_user_value_from_the_wire() {
    let options = crate::engine::probe::pack_probe_options(12, 24);
    let mut param = crate::params::HookParam::new(0x1000);
    param.user_value = options;
    let raw = RawHookParam::from(&param);

    assert_eq!(raw.user_value as usize, options);
    assert_eq!(
        crate::engine::probe::probe_slots(raw.user_value as usize),
        12
    );
    assert_eq!(
        crate::engine::probe::probe_depth(raw.user_value as usize),
        24
    );
}
