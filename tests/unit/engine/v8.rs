use super::*;
use std::collections::HashMap;

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn magic_framing_round_trips_through_parse_and_build() {
    assert_eq!(MAGIC_SEND_A, b"\x01LUNAFROMJS\x01");
    assert_eq!(MAGIC_RECV_A, b"\x01LUNAFROMHOST\x01");

    let msg = w("\x01LUNAFROMJS\x01hookA\x0316\x041\x02こんにちは");
    let parsed = parse_before(&msg).expect("framed message parses");
    assert_eq!(parsed.name, "hookA");
    assert_eq!(parsed.split, 16);
    assert!(parsed.embed_able);
    assert_eq!(parsed.payload, w("こんにちは"));

    let base = HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::EMBED_ABLE;
    assert_eq!(apply_embed_able(base, parsed.embed_able), base);
    assert_eq!(
        apply_embed_able(base, false),
        HookType::USING_STRING | HookType::CODEC_UTF16
    );

    assert!(parse_before(&w("plain text")).is_none());

    assert!(parse_before(&w("\x01LUNAFROMJS\x01name\x0312")).is_none());

    assert!(parse_before(&w("\x01LUNAFROMJS\x01n\x03ab\x040\x02x")).is_none());

    let built = parse_after(&w("번역"), &w("Meiryo"), 0.5);
    let expected = w("\x01LUNAFROMHOST\x01Meiryo\x020.500000\x03번역");
    assert_eq!(built, expected);

    let built = parse_after(&[], &[], 1.0);
    assert!(built.ends_with(&w("\x021.000000\x03")));
}

#[test]
fn init_v8_functions_requires_the_context_and_one_full_branch() {
    let names = &X64_NAMES;

    assert!(init_v8_functions(names, &|_| None).is_none());

    let ctx_only = |name: &str| (name == names.get_current_context).then_some(1);
    assert!(init_v8_functions(names, &ctx_only).is_none());

    let local = move |name: &str| {
        if name == names.get_current_context {
            Some(1)
        } else if name == names.new_from_utf8_local {
            Some(2)
        } else if name == names.compile_local[0] {
            Some(3)
        } else if name == names.run_local {
            Some(4)
        } else {
            None
        }
    };
    let funcs = init_v8_functions(names, &local).expect("local branch");
    assert_eq!(funcs.variant, NewFromUtf8Variant::Local);
    assert_eq!(funcs.new_from_utf8, 2);
    assert_eq!(funcs.compile, 3);
    assert_eq!(funcs.run, 4);

    let maybe = move |name: &str| {
        if name == names.get_current_context {
            Some(10)
        } else if name == names.new_from_utf8_maybelocal {
            Some(11)
        } else if name == names.compile_maybelocal {
            Some(12)
        } else if name == names.run_maybelocal {
            Some(13)
        } else {
            None
        }
    };
    let funcs = init_v8_functions(names, &maybe).expect("maybelocal branch");
    assert_eq!(funcs.variant, NewFromUtf8Variant::MaybeLocal);

    let local_missing_run = move |name: &str| {
        if name == names.get_current_context {
            Some(30)
        } else if name == names.new_from_utf8_local {
            Some(31)
        } else if name == names.compile_local[0] {
            Some(32)
        } else if name == names.new_from_utf8_maybelocal {
            Some(33)
        } else if name == names.compile_maybelocal {
            Some(34)
        } else if name == names.run_maybelocal {
            Some(35)
        } else {
            None
        }
    };
    assert!(init_v8_functions(names, &local_missing_run).is_none());

    let maybe_missing_run = move |name: &str| {
        if name == names.get_current_context {
            Some(40)
        } else if name == names.new_from_utf8_maybelocal {
            Some(41)
        } else if name == names.compile_maybelocal {
            Some(42)
        } else {
            None
        }
    };
    assert!(init_v8_functions(names, &maybe_missing_run).is_none());

    let both = move |name: &str| {
        if name == names.new_from_utf8_local {
            Some(20)
        } else if name == names.compile_local[1] {
            Some(21)
        } else if name == names.run_local {
            Some(22)
        } else if name == names.new_from_utf8_maybelocal {
            Some(23)
        } else if name == names.compile_maybelocal {
            Some(24)
        } else if name == names.run_maybelocal {
            Some(25)
        } else if name == names.get_current_context {
            Some(26)
        } else {
            None
        }
    };
    assert_eq!(
        init_v8_functions(names, &both).unwrap().variant,
        NewFromUtf8Variant::Local
    );
}

#[test]
fn patch_substitutions_fill_all_three_slots() {
    let src = "fetch('http://127.0.0.1:INTERNAL_HTTP_PORT'); IS_PACKED; IS_USECLIPBOARD;";
    let out = apply_patch_substitutions(src, true, false, 51234);
    assert!(out.contains(":51234"));
    assert!(out.contains("IS_PACKED".replace("IS_PACKED", "1").as_str()));
    assert!(out.contains("; 1;"));
    assert!(out.contains("IS_USECLIPBOARD".replace("IS_USECLIPBOARD", "0").as_str()));

    assert!(!is_packed_from_file_size(PACKED_FILE_SIZE_LIMIT));
    assert!(is_packed_from_file_size(PACKED_FILE_SIZE_LIMIT + 1));
}

#[test]
fn string_filter_drops_magics_urls_and_paths_then_strips_spans() {
    assert!(string_filter_should_drop(b"a\x01LUNAFROMJS\x01b"));
    assert!(string_filter_should_drop(b"\x01LUNAFROMHOST\x01"));
    assert!(string_filter_should_drop(b"see http://example.com"));
    assert!(string_filter_should_drop(b"see https://example.com"));
    assert!(string_filter_should_drop(br"C:\\?\volume\path"));
    assert!(!string_filter_should_drop("just game text あ".as_bytes()));

    assert_eq!(
        strip_span_markup(b"<span style=x>text</span>"),
        b"text".to_vec()
    );
    assert_eq!(strip_span_markup(b"a<span>b</span>c"), b"abc".to_vec());
    assert_eq!(strip_span_markup(b"untouched"), b"untouched".to_vec());
}

#[test]
fn marker_files_decide_clipboard_and_injection() {
    assert!(use_inject_js(false));
    assert!(!use_inject_js(true));
    assert!(use_clipboard(false));
    assert!(!use_clipboard(true));
}

struct FakeV8 {
    arch: crate::engine::Architecture,
    exports: HashMap<&'static str, usize>,
    files: Vec<String>,
    port: i32,
    installed: std::sync::Mutex<Vec<(&'static str, usize)>>,
    ran_script: std::sync::Mutex<Vec<String>>,
    dont_detach: std::sync::Mutex<bool>,
    next: usize,
}

impl FakeV8 {
    fn new(arch: crate::engine::Architecture) -> Self {
        Self {
            arch,
            exports: HashMap::new(),
            files: vec![],
            port: 40321,
            installed: std::sync::Mutex::new(Vec::new()),
            ran_script: std::sync::Mutex::new(Vec::new()),
            dont_detach: std::sync::Mutex::new(false),
            next: 0x1000,
        }
    }
    fn with_all_x64_exports(mut self) -> Self {
        let names = &X64_NAMES;
        for name in [
            names.request_interrupt,
            names.new_from_utf8_local,
            names.get_current_context,
            names.compile_local[0],
            names.run_local,
            "?Length@String@v8@@QEBAHXZ",
            "?WriteUtf8@String@v8@@QEBAHPEADHPEAHH@Z",
            "?Utf8Length@String@v8@@QEBAHXZ",
            "?Write@String@v8@@QEBAHPEAGHHH@Z",
            "?Write@String@v8@@QEBAHPEAVIsolate@2@PEAGHHH@Z",
            "?GetCurrent@Isolate@v8@@SAPEAV12@XZ",
        ] {
            self.next += 0x10;
            self.exports.insert(name, self.next);
        }
        self.exports.insert("SetClipboardData", 0x9000);
        self
    }
    fn installed(&self) -> Vec<(&'static str, usize)> {
        self.installed.lock().unwrap().clone()
    }
}

impl V8Host for FakeV8 {
    fn architecture(&self) -> crate::engine::Architecture {
        self.arch
    }
    fn resolve_export(&self, module: &str, function: &str) -> Option<usize> {
        match module {
            "" | "node.dll" | "user32.dll" => self.exports.get(function).copied(),
            _ => None,
        }
    }
    fn module_filename(&self) -> Option<String> {
        Some("C:\\sample\\nw.exe".into())
    }
    fn module_file_size(&self) -> Option<i64> {
        Some(1024 * 1024 * 300)
    }
    fn file_exists(&self, path: &str) -> bool {
        self.files.iter().any(|f| f == path)
    }
    fn font_family(&self) -> Vec<u16> {
        w("Meiryo")
    }
    fn font_size_relative(&self) -> f32 {
        1.0
    }
    fn http_port(&mut self) -> i32 {
        self.port
    }
    fn js_patch_source(&self) -> String {
        "patch(IS_PACKED, IS_USECLIPBOARD, INTERNAL_HTTP_PORT)".into()
    }
    fn log(&self, _: &str) {}
    fn process_id(&self) -> u32 {
        1234
    }
    fn install_hook(&mut self, request: &V8HookRequest) -> bool {
        self.installed
            .lock()
            .unwrap()
            .push((request.name, request.address));
        true
    }
    fn content_bypass_address(&self) -> Option<usize> {
        Some(0xcafe)
    }
    fn set_dont_detach(&mut self) {
        *self.dont_detach.lock().unwrap() = true;
    }
    fn run_interrupt_script(
        &mut self,
        _functions: &V8FunctionSet,
        isolate: usize,
        script_source: &str,
    ) -> bool {
        self.ran_script
            .lock()
            .unwrap()
            .push(format!("{isolate}:{script_source}"));
        true
    }
    fn call_get_current_isolate(&self, _address: usize) -> Option<usize> {
        Some(0xbeef)
    }
}

#[test]
fn embedded_js_patch_contains_upstream_placeholders() {
    assert!(!LUNAJSPATCH_SOURCE.is_empty());
    assert!(LUNAJSPATCH_SOURCE.contains("IS_PACKED"));
    assert!(LUNAJSPATCH_SOURCE.contains("IS_USECLIPBOARD"));
    assert!(LUNAJSPATCH_SOURCE.contains("INTERNAL_HTTP_PORT"));
}

#[test]
fn try_hook_v8_installs_accessors_and_runs_the_script() {
    let mut host = FakeV8::new(crate::engine::Architecture::X64).with_all_x64_exports();
    let ok = try_hook_v8(&mut host);
    assert!(ok);
    let installed = host.installed();

    assert_eq!(installed.len(), 5, "{installed:?}");
    assert!(installed.iter().any(|(n, _)| *n == "v8::String::Length"));
    assert!(installed.iter().any(|(n, _)| *n == "v8::String::Write"));
    assert!(
        installed
            .iter()
            .any(|(n, _)| *n == "v8::String::Write::isolate")
    );

    let bypass = installed
        .iter()
        .find(|(n, a)| *n == "nwjs/electron rpgmakermv/tyranoscript" && *a == 0xcafe);
    assert!(bypass.is_some(), "{installed:?}");

    let ran = host.ran_script.lock().unwrap();
    assert_eq!(ran.len(), 1);
    assert!(ran[0].starts_with("48879:"), "{ran:?}");
    assert!(ran[0].contains("patch(1, 1, 40321)"), "{ran:?}");
    assert!(*host.dont_detach.lock().unwrap());
}

#[test]
fn try_hook_v8_honors_the_disable_markers() {
    let mut host = FakeV8::new(crate::engine::Architecture::X64).with_all_x64_exports();
    host.files
        .push("C:\\sample\\disable.V8.Script.Run".to_string());
    let ok = try_hook_v8(&mut host);

    assert!(ok);
    assert_eq!(host.installed().len(), 3);
    assert!(host.ran_script.lock().unwrap().is_empty());
}

#[test]
fn try_hook_v8_falls_back_to_isolate_getter_hooks() {
    let mut host = FakeV8::new(crate::engine::Architecture::X64);

    let names = &X64_NAMES;
    for name in [
        names.request_interrupt,
        names.new_from_utf8_local,
        names.get_current_context,
        names.compile_local[0],
        names.run_local,
        "?Length@String@v8@@QEBAHXZ",
        "?WriteUtf8@String@v8@@QEBAHPEADHPEAHH@Z",
        "?Utf8Length@String@v8@@QEBAHXZ",
    ] {
        host.next += 0x10;
        host.exports.insert(name, host.next);
    }

    let ok = try_hook_v8(&mut host);
    assert!(ok);
    let installed = host.installed();

    assert_eq!(installed.len(), 3, "{installed:?}");
    assert!(installed.iter().any(|(n, _)| *n == "v8::String::Length"));
    assert!(installed.iter().any(|(n, _)| *n == "isolategetter"));
    assert!(
        installed
            .iter()
            .any(|(n, a)| *n == "nwjs/electron rpgmakermv/tyranoscript" && *a == 0xcafe)
    );
    assert!(host.ran_script.lock().unwrap().is_empty());
}

#[test]
fn try_hook_v8_returns_false_without_any_module() {
    let mut host = FakeV8::new(crate::engine::Architecture::X64);
    let ok = try_hook_v8(&mut host);
    assert!(!ok);
    assert!(host.installed().is_empty());
}

#[test]
fn module_presence_does_not_require_the_length_export() {
    let mut host = FakeV8::new(crate::engine::Architecture::X64);
    for name in [
        "?WriteUtf8@String@v8@@QEBAHPEADHPEAHH@Z",
        "?Utf8Length@String@v8@@QEBAHXZ",
        "?Write@String@v8@@QEBAHPEAGHHH@Z",
    ] {
        host.next += 0x10;
        host.exports.insert(name, host.next);
    }
    let ok = try_hook_v8(&mut host);
    assert!(ok);
    let installed = host.installed();
    assert_eq!(installed.len(), 1, "{installed:?}");
    assert!(installed.iter().any(|(n, _)| *n == "v8::String::Write"));
    assert!(!installed.iter().any(|(n, _)| *n == "v8::String::Length"));
}

#[test]
fn clipboard_and_content_bypass_sources_are_distinguished() {
    use crate::engine::config::{ExtractionSource, Register, StackSlot, X86StackSlot};

    assert!(is_v8_clipboard_source(ExtractionSource::Register(
        Register::Rdx
    )));
    assert!(is_v8_clipboard_source(ExtractionSource::Stack(
        StackSlot::X86(X86StackSlot(2))
    )));
    assert!(!is_v8_clipboard_source(ExtractionSource::Register(
        Register::Rcx
    )));

    assert!(is_v8_content_bypass_source(ExtractionSource::Register(
        Register::Rcx
    )));
    assert!(is_v8_content_bypass_source(ExtractionSource::Stack(
        StackSlot::X86(X86StackSlot(1))
    )));
    assert!(!is_v8_content_bypass_source(ExtractionSource::Register(
        Register::Rdx
    )));
}

#[test]
fn embed_fun_resolves_clipboard_and_content_bypass_by_source() {
    let clipboard =
        crate::engine::config::HookConfig::v8_clipboard(crate::engine::Architecture::X64);
    let bypass =
        crate::engine::config::HookConfig::v8_content_bypass(crate::engine::Architecture::X64);

    assert!(clipboard.hook_type.contains(HookType::EMBED_ABLE));
    assert!(bypass.hook_type.contains(HookType::EMBED_ABLE));

    assert_eq!(
        clipboard.embed_fun().map(|f| f as usize),
        Some(v8_clipboard_embed_callback as *const () as usize)
    );
    assert_eq!(
        bypass.embed_fun().map(|f| f as usize),
        Some(v8_content_bypass_embed_callback as *const () as usize)
    );
}

#[test]
fn build_embed_frame_wraps_translated_bytes_and_null_terminates() {
    let translated_units: Vec<u16> = "번역".encode_utf16().collect();
    let mut translated_bytes = Vec::new();
    for unit in &translated_units {
        translated_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let frame = v8_build_embed_frame(&translated_bytes, &w("Meiryo"), 0.5);

    let expected_view = parse_after(&translated_units, &w("Meiryo"), 0.5);
    let mut expected_bytes = Vec::new();
    for unit in &expected_view {
        expected_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    expected_bytes.extend_from_slice(&[0, 0]);

    assert_eq!(frame, expected_bytes);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn content_bypass_write_targets_the_rcx_register_on_x64() {
    let context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    let bytes = vec![1u8, 2, 3, 4];
    let write = v8_content_bypass_write(&context, bytes.clone()).expect("write");
    assert_eq!(write.ops.len(), 1);
    match &write.ops[0] {
        crate::engine::config::EmbedOp::PointerToRegister { register, buffer } => {
            assert_eq!(*register, crate::engine::config::Register::Rcx);
            assert_eq!(*buffer, bytes);
        }
        other => panic!("unexpected op: {other:?}"),
    }
}

#[cfg(target_arch = "x86")]
#[test]
fn content_bypass_write_targets_stack_slot_one_on_x86() {
    let mut stack = [0usize; 4];
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let bytes = vec![5u8, 6, 7];
    let write = v8_content_bypass_write(&context, bytes.clone()).expect("write");
    assert_eq!(write.ops.len(), 1);
    let slot1 = context.stack_slot_address(1).unwrap();
    match &write.ops[0] {
        crate::engine::config::EmbedOp::PointerToMemory {
            slot_address,
            buffer,
        } => {
            assert_eq!(*slot_address, slot1);
            assert_eq!(*buffer, bytes);
        }
        other => panic!("unexpected op: {other:?}"),
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn clipboard_write_sets_the_rdx_register_value_on_x64() {
    let context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    let write = v8_clipboard_write(&context, 0x1234_5678).expect("write");
    assert_eq!(write.ops.len(), 1);
    match &write.ops[0] {
        crate::engine::config::EmbedOp::RegisterValue { register, value } => {
            assert_eq!(*register, crate::engine::config::Register::Rdx);
            assert_eq!(*value, 0x1234_5678);
        }
        other => panic!("unexpected op: {other:?}"),
    }
}

#[cfg(target_arch = "x86")]
#[test]
fn clipboard_write_overwrites_stack_slot_two_on_x86() {
    let mut stack = [0usize; 4];
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let write = v8_clipboard_write(&context, 0x9999_0000).expect("write");
    assert_eq!(write.ops.len(), 1);
    let slot2 = context.stack_slot_address(2).unwrap();
    match &write.ops[0] {
        crate::engine::config::EmbedOp::InPlace { address, bytes } => {
            assert_eq!(*address, slot2);
            assert_eq!(*bytes, 0x9999_0000usize.to_ne_bytes().to_vec());
        }
        other => panic!("unexpected op: {other:?}"),
    }
}

#[cfg(windows)]
#[test]
fn global_alloc_copy_round_trips_bytes_through_globallock() {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};

    let bytes = "클립보드\0"
        .encode_utf16()
        .fold(Vec::new(), |mut acc, unit| {
            acc.extend_from_slice(&unit.to_le_bytes());
            acc
        });
    let handle = v8_global_alloc_copy(&bytes).expect("alloc succeeds");
    unsafe {
        let locked = GlobalLock(handle as *mut core::ffi::c_void);
        assert!(!locked.is_null());
        let read = std::slice::from_raw_parts(locked as *const u8, bytes.len());
        assert_eq!(read, bytes.as_slice());
        GlobalUnlock(handle as *mut core::ffi::c_void);
        GlobalFree(handle as *mut core::ffi::c_void);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn content_bypass_text_fun_fills_the_embed_override_slot_from_the_message() {
    let mut on = w("\x01LUNAFROMJS\x01hookA\x0316\x041\x02텍스트");
    on.push(0);
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.rcx = on.as_ptr() as usize;
    let mut buffer = crate::filters::FilterBuffer::default();
    let mut split = None;
    v8_content_bypass_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(crate::embed::take_embed_able_override(), Some(true));
    assert_eq!(split, Some(16));
    assert!(!buffer.is_empty());

    let mut off = w("\x01LUNAFROMJS\x01hookA\x0316\x040\x02텍스트");
    off.push(0);
    let mut context2: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context2.rcx = off.as_ptr() as usize;
    let mut buffer2 = crate::filters::FilterBuffer::default();
    let mut split2 = None;
    v8_content_bypass_text_fun(&context2, &HookParam::default(), &mut buffer2, &mut split2);
    assert_eq!(crate::embed::take_embed_able_override(), Some(false));
}

#[cfg(target_arch = "x86")]
#[test]
fn content_bypass_text_fun_fills_the_embed_override_slot_from_the_message() {
    let mut on = w("\x01LUNAFROMJS\x01hookA\x0316\x041\x02텍스트");
    on.push(0);
    let mut stack = [0usize; 4];
    stack[1] = on.as_ptr() as usize;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let mut buffer = crate::filters::FilterBuffer::default();
    let mut split = None;
    v8_content_bypass_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(crate::embed::take_embed_able_override(), Some(true));
    assert_eq!(split, Some(16));
    assert!(!buffer.is_empty());

    let mut off = w("\x01LUNAFROMJS\x01hookA\x0316\x040\x02텍스트");
    off.push(0);
    let mut stack2 = [0usize; 4];
    stack2[1] = off.as_ptr() as usize;
    let mut context2: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context2.stack = stack2.as_mut_ptr();
    let mut buffer2 = crate::filters::FilterBuffer::default();
    let mut split2 = None;
    v8_content_bypass_text_fun(&context2, &HookParam::default(), &mut buffer2, &mut split2);
    assert_eq!(crate::embed::take_embed_able_override(), Some(false));
}

#[cfg(target_arch = "x86_64")]
#[test]
fn content_bypass_text_fun_leaves_the_slot_untouched_when_parsing_fails() {
    let _ = crate::embed::take_embed_able_override();

    let mut not_framed: Vec<u16> = "plain text".encode_utf16().collect();
    not_framed.push(0);
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.rcx = not_framed.as_ptr() as usize;
    let mut buffer = crate::filters::FilterBuffer::default();
    let mut split = None;
    v8_content_bypass_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.is_empty());
    assert_eq!(crate::embed::take_embed_able_override(), None);
}

#[cfg(target_arch = "x86")]
#[test]
fn content_bypass_text_fun_leaves_the_slot_untouched_when_parsing_fails() {
    let _ = crate::embed::take_embed_able_override();

    let mut not_framed: Vec<u16> = "plain text".encode_utf16().collect();
    not_framed.push(0);
    let mut stack = [0usize; 4];
    stack[1] = not_framed.as_ptr() as usize;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let mut buffer = crate::filters::FilterBuffer::default();
    let mut split = None;
    v8_content_bypass_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.is_empty());
    assert_eq!(crate::embed::take_embed_able_override(), None);
}

#[cfg(target_arch = "x86")]
mod thiscall_abi {
    use super::*;

    core::arch::global_asm!(
        ".globl _luna_thiscall_probe_1",
        "_luna_thiscall_probe_1:",
        "mov eax, [esp + 4]",
        "mov [eax], ecx",
        "ret 4",
        ".globl _luna_thiscall_probe_2",
        "_luna_thiscall_probe_2:",
        "mov eax, [esp + 4]",
        "mov [eax], ecx",
        "mov ecx, [esp + 8]",
        "mov [eax + 4], ecx",
        "ret 8",
        ".globl _luna_thiscall_probe_ret",
        "_luna_thiscall_probe_ret:",
        "mov eax, ecx",
        "ret",
        ".globl _luna_thiscall_probe_arg1",
        "_luna_thiscall_probe_arg1:",
        "mov eax, [esp + 4]",
        "ret 4",
        ".globl _luna_thiscall_probe_write",
        "_luna_thiscall_probe_write:",
        "mov eax, [esp + 8]",
        "mov [eax], ecx",
        "mov ecx, [esp + 4]",
        "mov [eax + 4], ecx",
        "mov ecx, [esp + 12]",
        "mov [eax + 8], ecx",
        "mov ecx, [esp + 20]",
        "mov [eax + 12], ecx",
        "mov ecx, [esp + 16]",
        "mov dword ptr [ecx], 4",
        "mov eax, 4",
        "ret 20",
        ".globl _luna_cdecl_probe_isolate",
        "_luna_cdecl_probe_isolate:",
        "mov eax, 195948557",
        "ret",
        ".globl _luna_thiscall_probe_len6",
        "_luna_thiscall_probe_len6:",
        "mov eax, 6",
        "ret 4",
        ".globl _luna_thiscall_probe_write_nihon",
        "_luna_thiscall_probe_write_nihon:",
        "mov eax, [esp + 8]",
        "mov dword ptr [eax], 0xE6A597E6",
        "mov word ptr [eax + 4], 0xAC9C",
        "mov byte ptr [eax + 6], 0",
        "mov ecx, [esp + 16]",
        "mov dword ptr [ecx], 2",
        "mov eax, 6",
        "ret 20",
        ".globl _luna_thiscall_probe_write_nihon_nul",
        "_luna_thiscall_probe_write_nihon_nul:",
        "mov eax, [esp + 8]",
        "mov dword ptr [eax], 0xE6A597E6",
        "mov word ptr [eax + 4], 0xAC9C",
        "mov byte ptr [eax + 6], 0",
        "mov ecx, [esp + 16]",
        "mov dword ptr [ecx], 2",
        "mov eax, 7",
        "ret 20",
    );

    unsafe extern "C" {
        fn luna_thiscall_probe_1();
        fn luna_thiscall_probe_2();
        fn luna_thiscall_probe_ret();
        fn luna_thiscall_probe_arg1();
        fn luna_thiscall_probe_write();
        fn luna_cdecl_probe_isolate();
        fn luna_thiscall_probe_len6();
        fn luna_thiscall_probe_write_nihon();
        fn luna_thiscall_probe_write_nihon_nul();
    }

    #[test]
    fn get_current_context_passes_the_isolate_in_ecx() {
        let address = luna_thiscall_probe_1 as *const () as usize;
        assert_eq!(
            unsafe { v8_get_current_context(address, 0xdead_beef) },
            0xdead_beef
        );
    }

    #[test]
    fn script_run_local_passes_the_script_in_ecx() {
        let address = luna_thiscall_probe_1 as *const () as usize;
        assert_eq!(
            unsafe { v8_script_run_local(address, 0x1234_5678) },
            0x1234_5678
        );
    }

    #[test]
    fn script_run_maybe_puts_the_context_after_the_return_buffer() {
        let address = luna_thiscall_probe_2 as *const () as usize;
        let mut slots = [0usize; 2];
        unsafe {
            let call: unsafe extern "fastcall" fn(usize, usize, *mut usize, usize) =
                std::mem::transmute(address);
            call(0x1111_2222, 0, slots.as_mut_ptr(), 0x3333_4444);
        }
        assert_eq!(slots, [0x1111_2222, 0x3333_4444]);
        assert_eq!(
            unsafe { v8_script_run_maybe(address, 0x1111_2222, 0x3333_4444) },
            0x1111_2222
        );
    }

    #[test]
    fn utf8_length_passes_the_string_in_ecx() {
        let address = luna_thiscall_probe_ret as *const () as usize;
        assert_eq!(unsafe { v8_utf8_length(address, 0x7fff_0001) }, 0x7fff_0001);
    }
    #[test]
    fn utf8_length_isolate_puts_the_isolate_in_the_first_stack_slot() {
        let address = luna_thiscall_probe_arg1 as *const () as usize;
        assert_eq!(
            unsafe { v8_utf8_length_isolate(address, 0x1000_0001, 0x0bad_f00du32 as i32 as usize) }
                as u32,
            0x0bad_f00d
        );
    }

    #[test]
    fn write_utf8_isolate_orders_the_isolate_before_the_buffer() {
        let address = luna_thiscall_probe_write as *const () as usize;
        let mut slots = [0u32; 4];
        let mut written = 0i32;
        let result = unsafe {
            v8_write_utf8_isolate(
                address,
                0xaaaa_0001,
                0xbbbb_0002,
                slots.as_mut_ptr().cast::<i8>(),
                0x33,
                &raw mut written,
                0x44,
            )
        };
        assert_eq!(result, 4);
        assert_eq!(written, 4);
        assert_eq!(slots, [0xaaaa_0001, 0xbbbb_0002, 0x33, 0x44]);
    }

    #[test]
    fn isolate_pair_is_taken_only_when_every_address_resolved() {
        let runtime = V8StringRuntime {
            utf8_length: 1,
            write_utf8: 2,
            utf8_length_isolate: 3,
            write_utf8_isolate: 4,
            get_current_isolate: luna_cdecl_probe_isolate as *const () as usize,
        };
        assert_eq!(unsafe { runtime.isolate_pair() }, Some((0x0badf00d, 3, 4)));

        let plain = V8StringRuntime {
            write_utf8_isolate: 0,
            ..runtime
        };
        assert_eq!(unsafe { plain.isolate_pair() }, None);
    }
    #[test]
    fn read_utf8_cuts_on_the_byte_count_not_the_character_count() {
        let runtime = V8StringRuntime {
            utf8_length: 0,
            write_utf8: 0,
            utf8_length_isolate: luna_thiscall_probe_len6 as *const () as usize,
            write_utf8_isolate: luna_thiscall_probe_write_nihon as *const () as usize,
            get_current_isolate: luna_cdecl_probe_isolate as *const () as usize,
        };
        let bytes = unsafe { runtime.read_utf8(0x1234_5678) }.expect("문자열을 읽는다");
        assert_eq!(String::from_utf8(bytes).expect("utf-8"), "日本");
    }
    #[test]
    fn read_utf8_drops_the_counted_null_terminator() {
        let runtime = V8StringRuntime {
            utf8_length: 0,
            write_utf8: 0,
            utf8_length_isolate: luna_thiscall_probe_len6 as *const () as usize,
            write_utf8_isolate: luna_thiscall_probe_write_nihon_nul as *const () as usize,
            get_current_isolate: luna_cdecl_probe_isolate as *const () as usize,
        };
        let bytes = unsafe { runtime.read_utf8(0x1234_5678) }.expect("문자열을 읽는다");
        assert_eq!(String::from_utf8(bytes).expect("utf-8"), "日本");
    }
}
