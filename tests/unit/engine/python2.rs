use super::*;
use crate::engine::config::Register;
use crate::engine::{ExportEvidence, ExportSymbol, config::first_success, python3::Python3Adapter};

fn py2_fixture(ptr_width: usize, units: &[u16]) -> (Vec<u8>, Vec<u8>) {
    let mut object = vec![0u8; ptr_width * 6];
    for w in 0..ptr_width {
        object[w] = 0x80;
        object[ptr_width + w] = 0x40;
    }

    match ptr_width {
        8 => object[ptr_width * 2..ptr_width * 2 + 8]
            .copy_from_slice(&(units.len() as u64).to_le_bytes()),
        _ => object[ptr_width * 2..ptr_width * 2 + 4]
            .copy_from_slice(&(units.len() as i32).to_le_bytes()),
    }

    match ptr_width {
        8 => object[ptr_width * 3..ptr_width * 3 + 8].copy_from_slice(&0x1000u64.to_le_bytes()),
        _ => object[ptr_width * 3..ptr_width * 3 + 4].copy_from_slice(&0x1000u32.to_le_bytes()),
    }
    let mut buffer = Vec::new();
    for u in units {
        buffer.extend_from_slice(&u.to_le_bytes());
    }
    (object, buffer)
}

#[test]
fn parses_header_and_buffer_at_both_widths() {
    for w in [4usize, 8usize] {
        let (object, buffer) = py2_fixture(w, &['あ' as u16, 'い' as u16]);
        let text = parse_py2_unicode_object(&object, &buffer, w).expect("parses at width {w}");
        assert_eq!(text.units, vec!['あ' as u16, 'い' as u16]);
        assert!(!text.split, "no % present");
    }
}

#[test]
fn meta_reads_str_pointer_and_length() {
    let (object, _buffer) = py2_fixture(8, &['a' as u16, 'b' as u16, 'c' as u16]);
    let meta = py2_unicode_meta(&object, 8).expect("x64 meta");
    assert_eq!(meta.length, 3);
    assert_eq!(meta.str_ptr, 0x1000);

    let (object, _buffer) = py2_fixture(4, &['a' as u16]);
    let meta = py2_unicode_meta(&object, 4).expect("x86 meta");
    assert_eq!(meta.length, 1);
    assert_eq!(meta.str_ptr, 0x1000);
}

#[test]
fn bare_percent_sets_split_and_survives() {
    let (object, buffer) = py2_fixture(8, &[b'5' as u16, b'0' as u16, '%' as u16, 0x3069, 0x3044]);
    let text = parse_py2_unicode_object(&object, &buffer, 8).expect("bare % passes");
    assert!(text.split);

    let (object, buffer) = py2_fixture(8, &[b'x' as u16, b'x' as u16, '%' as u16]);
    let text = parse_py2_unicode_object(&object, &buffer, 8).expect("trailing % passes");
    assert!(text.split);

    let (object, buffer) = py2_fixture(8, &['%' as u16, '%' as u16]);
    let text = parse_py2_unicode_object(&object, &buffer, 8).expect("%% passes");
    assert!(text.split);
}

#[test]
fn format_specifiers_rejected() {
    for spec in [
        &[b'%' as u16, b's' as u16][..],
        &[b'a' as u16, b'%' as u16, b'd' as u16][..],
        &[b'%' as u16, b'%' as u16, b'd' as u16][..],
        &[b'%' as u16, b'1' as u16][..],
    ] {
        let (object, buffer) = py2_fixture(8, spec);
        assert!(
            parse_py2_unicode_object(&object, &buffer, 8).is_none(),
            "format specifier rejected"
        );
    }
}

#[test]
fn empty_length_zero_and_truncated_buffers() {
    let (object, buffer) = py2_fixture(8, &[]);
    let text = parse_py2_unicode_object(&object, &buffer, 8).expect("empty parses");
    assert!(text.units.is_empty());
    assert!(!text.split);

    let (mut object, buffer) = py2_fixture(8, &['a' as u16]);
    object[16..24].copy_from_slice(&(-1i64).to_le_bytes());
    assert!(parse_py2_unicode_object(&object, &buffer, 8).is_none());

    let (object, buffer) = py2_fixture(8, &['a' as u16]);
    assert!(parse_py2_unicode_object(&object[..16], &buffer, 8).is_none());

    let (object, buffer) = py2_fixture(8, &['a' as u16, 'b' as u16]);
    assert!(parse_py2_unicode_object(&object, &buffer[..2], 8).is_none());
}

#[test]
fn oversized_length_is_capped_before_dereference() {
    let (mut object, buffer) = py2_fixture(8, &['a' as u16]);

    object[16..24].copy_from_slice(&((TEXT_BUFFER_SIZE * 4) as i64).to_le_bytes());
    assert!(parse_py2_unicode_object(&object, &buffer, 8).is_none());
}

#[test]
fn config_preserves_original_flags_and_dual_arch() {
    let x64 = HookConfig::python2(Architecture::X64, true);
    let x86 = HookConfig::python2(Architecture::X86, false);
    assert_eq!(x64.architecture, Architecture::X64);
    assert_eq!(x86.architecture, Architecture::X86);
    let expected = HookType::CODEC_UTF16
        | HookType::USING_STRING
        | HookType::NO_CONTEXT
        | HookType::FULL_STRING
        | HookType::EMBED_ABLE;
    assert_eq!(x64.hook_type, expected);
    assert_eq!(
        x86.hook_type,
        HookType::CODEC_UTF16
            | HookType::USING_STRING
            | HookType::NO_CONTEXT
            | HookType::FULL_STRING
    );
    assert_eq!(x64.extraction.source.hook_offset(), Some(0));
    assert_eq!(x64.extraction.encoding, SourceEncoding::Utf16);
    assert!(x64.text_fun.is_some() && x86.text_fun.is_some());
    let param = x64.hook_param(0x1000).unwrap();
    assert_eq!(&param.name[..8], b"python2\0");
}

#[test]
fn discover_resolves_ucs2_format_from_python2_modules() {
    let adapter = Python2Adapter;
    for (module, arch) in [
        ("python27.dll", Architecture::X86),
        ("libpython2.7.dll", Architecture::X64),
        ("PYTHON26.DLL", Architecture::X86),
    ] {
        let input = ExportEvidence::new(
            arch,
            [
                ExportSymbol::new(module, "PyUnicodeUCS2_Format", 0x1000),
                ExportSymbol::new(module, "PyUnicodeUCS2_FromObject", 0x2000),
                ExportSymbol::new(module, "PyUnicodeUCS2_FromUnicode", 0x3000),
            ],
        );
        let candidates = adapter.discover(&input).candidates().to_vec();
        assert_eq!(candidates.len(), 1, "module {module}");
        assert_eq!(candidates[0].address, 0x1000);
        assert_eq!(candidates[0].config.name, "python2");
        assert_eq!(candidates[0].config.architecture, arch);
        assert!(
            candidates[0]
                .config
                .hook_type
                .contains(HookType::EMBED_ABLE)
        );
    }
}

#[test]
fn discover_requires_fromobject_and_embed_gates_on_fromunicode() {
    let adapter = Python2Adapter;

    let no_from_object = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "python27.dll",
            "PyUnicodeUCS2_Format",
            0x1000,
        )],
    );
    assert_eq!(adapter.discover(&no_from_object), DiscoveryResult::NoMatch);

    let foreign_from_object = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_Format", 0x1000),
            ExportSymbol::new("python26.dll", "PyUnicodeUCS2_FromObject", 0x2000),
        ],
    );
    assert_eq!(
        adapter.discover(&foreign_from_object),
        DiscoveryResult::NoMatch
    );

    let no_from_unicode = ExportEvidence::new(
        Architecture::X86,
        [
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_Format", 0x1000),
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_FromObject", 0x2000),
        ],
    );
    let candidates = adapter.discover(&no_from_unicode).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert!(
        !candidates[0]
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );
}

#[test]
fn python2_module_match_enumerates_minors_zero_through_eight() {
    let adapter = Python2Adapter;
    let exports = |module: &str| {
        ExportEvidence::new(
            Architecture::X86,
            [
                ExportSymbol::new(module, "PyUnicodeUCS2_Format", 0x1000),
                ExportSymbol::new(module, "PyUnicodeUCS2_FromObject", 0x2000),
            ],
        )
    };
    let edge_result = adapter.discover(&exports("python28.dll"));
    assert_eq!(edge_result.candidates()[0].address, 0x1000);
    let lib_edge_result = adapter.discover(&exports("libpython2.0.dll"));
    assert_eq!(lib_edge_result.candidates()[0].address, 0x1000);

    for out_of_range in ["python29.dll", "libpython2.9.dll"] {
        assert_eq!(
            adapter.discover(&exports(out_of_range)),
            DiscoveryResult::NoMatch,
            "{out_of_range}"
        );
    }
}

#[test]
fn discover_is_no_match_for_wrong_symbol_module_or_python3_module() {
    let adapter = Python2Adapter;
    let wrong_symbol = ExportEvidence::new(
        Architecture::X86,
        [ExportSymbol::new(
            "python27.dll",
            "PyUnicode_Format",
            0x1000,
        )],
    );
    assert_eq!(adapter.discover(&wrong_symbol), DiscoveryResult::NoMatch);

    let wrong_module = ExportEvidence::new(
        Architecture::X86,
        [ExportSymbol::new(
            "kernel32.dll",
            "PyUnicodeUCS2_Format",
            0x1000,
        )],
    );
    assert_eq!(adapter.discover(&wrong_module), DiscoveryResult::NoMatch);

    let py3_module = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "python310.dll",
            "PyUnicodeUCS2_Format",
            0x1000,
        )],
    );
    assert_eq!(adapter.discover(&py3_module), DiscoveryResult::NoMatch);
}

#[test]
fn x64_original_tries_python2_before_python3() {
    let input = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("python310.dll", "PyUnicode_Format", 0x3000),
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_Format", 0x2000),
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_FromObject", 0x2500),
        ],
    );
    let result = first_success([
        Box::new(|| Python2Adapter.discover(&input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(|| Python3Adapter.discover(&input)) as Box<dyn FnOnce() -> DiscoveryResult>,
    ]);
    let candidates = result.candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0].address, 0x2000,
        "python2 wins in source order"
    );
    assert_eq!(candidates[0].config.name, "python2");
}

#[test]
fn python2_minor_parses_module_names() {
    assert_eq!(python2_minor("python27.dll"), Some(7));
    assert_eq!(python2_minor("libpython2.7.dll"), Some(7));
    assert_eq!(python2_minor("python26.dll"), Some(6));
    assert_eq!(python2_minor("PYTHON27.DLL"), Some(7));
    assert_eq!(python2_minor("libpython2.6.dll"), Some(6));

    assert_eq!(python2_minor("python310.dll"), None);
    assert_eq!(python2_minor("libpython3.dll"), None);
    assert_eq!(python2_minor("python2X.dll"), None);
    assert_eq!(python2_minor("libpython2.dll"), None);
}

#[test]
fn discover_falls_back_to_host_bridge_when_format_absent() {
    for arch in [Architecture::X64, Architecture::X86] {
        let exports = [
            ExportSymbol::new("python27.dll", "PyGILState_Ensure", 0x1000),
            ExportSymbol::new("python27.dll", "PyGILState_Release", 0x2000),
            ExportSymbol::new("python27.dll", "PyRun_SimpleString", 0x3000),
            ExportSymbol::new("python27.dll", "PyImport_ImportModule", 0x4000),
            ExportSymbol::new("lunahook_rs.dll", "luna_internal_renpy_call_host", 0x5000),
        ];
        let input = ExportEvidence::new(arch, exports);
        let result = Python2Adapter.discover(&input);
        let candidates = result.candidates().to_vec();
        assert_eq!(candidates.len(), 1, "{arch:?}");
        assert_eq!(candidates[0].address, 0x5000);
        assert_eq!(candidates[0].config.name, "hookrenpy");
        assert_eq!(candidates[0].config.architecture, arch);
    }
}

#[test]
fn discover_skips_bridge_for_python_minor_six_or_less() {
    let exports = [
        ExportSymbol::new("python26.dll", "PyGILState_Ensure", 0x1000),
        ExportSymbol::new("python26.dll", "PyGILState_Release", 0x2000),
        ExportSymbol::new("python26.dll", "PyRun_SimpleString", 0x3000),
        ExportSymbol::new("python26.dll", "PyImport_ImportModule", 0x4000),
        ExportSymbol::new("lunahook_rs.dll", "luna_internal_renpy_call_host", 0x5000),
    ];
    let input = ExportEvidence::new(Architecture::X64, exports);
    assert_eq!(Python2Adapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn discover_prefers_format_hook_over_bridge() {
    let exports = [
        ExportSymbol::new("python27.dll", "PyUnicodeUCS2_Format", 0x1000),
        ExportSymbol::new("python27.dll", "PyUnicodeUCS2_FromObject", 0x1500),
        ExportSymbol::new("python27.dll", "PyUnicodeUCS2_FromUnicode", 0x1600),
        ExportSymbol::new("python27.dll", "PyGILState_Ensure", 0x2000),
        ExportSymbol::new("python27.dll", "PyGILState_Release", 0x3000),
        ExportSymbol::new("python27.dll", "PyRun_SimpleString", 0x4000),
        ExportSymbol::new("python27.dll", "PyImport_ImportModule", 0x5000),
        ExportSymbol::new("lunahook_rs.dll", "luna_internal_renpy_call_host", 0x6000),
    ];
    let input = ExportEvidence::new(Architecture::X86, exports);
    let candidates = Python2Adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1000, "f1 (Format) wins");
    assert_eq!(candidates[0].config.name, "python2");
}

#[test]
#[cfg(target_arch = "x86_64")]
fn text_fun_emits_argof_one_units_and_split() {
    let mut object = [0u8; 8 * 6];
    let units: Vec<u16> = vec![b'a' as u16, '%' as u16, 0x3069];
    let buffer = units.clone();
    let buffer_ptr = buffer.as_ptr() as usize;
    object[16..24].copy_from_slice(&(units.len() as i64).to_le_bytes());
    object[24..32].copy_from_slice(&buffer_ptr.to_le_bytes());

    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    context.rcx = object.as_ptr() as usize;

    let mut buf = FilterBuffer::new();
    let mut split = None;
    python2_text_fun(&context, &HookParam::new(0), &mut buf, &mut split);
    assert_eq!(buf.as_utf16(), units);
    assert_eq!(split, Some(1));

    let plain: Vec<u16> = vec![b'a' as u16, 'b' as u16];
    object[16..24].copy_from_slice(&(plain.len() as i64).to_le_bytes());
    object[24..32].copy_from_slice(&(plain.as_ptr() as usize).to_le_bytes());
    let mut buf = FilterBuffer::new();
    let mut split = Some(0);
    python2_text_fun(&context, &HookParam::new(0), &mut buf, &mut split);
    assert_eq!(buf.as_utf16(), plain);
    assert_eq!(split, None);

    context.rcx = 0;
    let mut buf = FilterBuffer::new();
    let mut split = Some(0);
    python2_text_fun(&context, &HookParam::new(0), &mut buf, &mut split);
    assert!(buf.is_empty());
}

fn w(text: &str) -> Vec<u16> {
    text.chars().map(|c| c as u16).collect()
}

fn filtered(text: &str) -> Vec<u16> {
    let mut buffer = FilterBuffer::from_utf16(&w(text));
    renpy_common_filter(&mut buffer, &HookParam::new(0));
    buffer.as_utf16().into_owned()
}

#[test]
fn common_filter_unwraps_exact_and_param_tags() {
    assert_eq!(filtered("{b}hello{/b}"), w("hello"));
    assert_eq!(filtered("a{b}x{/b}{b}y{/b}z"), w("axyz"));
    assert_eq!(filtered("{color=#fff}text{/color}"), w("text"));
    assert_eq!(filtered("{b=large}x{/b}"), w("x"));
    assert_eq!(filtered("{plain}raw{/plain}"), w("raw"));
    assert_eq!(filtered("{outlinecolor=#000}x{/outlinecolor}"), w("x"));
    assert_eq!(filtered("{i}a{/i}-{u}b{/u}-{s}c{/s}"), w("a-b-c"));
}

#[test]
fn common_filter_missing_close_or_param_open_survives() {
    assert_eq!(filtered("{b}hi"), w("{b}hi"));

    assert_eq!(filtered("x{b=red}y"), w("x{b=red}y"));
}

#[test]
fn common_filter_exact_pass_order_matches_the_original() {
    assert_eq!(filtered("{b=red}one{/b}{b}two{/b}"), w("onetwo"));
}

#[test]
fn common_filter_line_bound_replicates_ecma_dot() {
    assert_eq!(filtered("{b}line1\nline2{/b}"), w("{b}line1\nline2{/b}"));

    assert_eq!(filtered("{b}a{/b}\n{b}b{/b}"), w("a\nb"));

    assert_eq!(filtered("x{p=a\nb}"), w("x{p=a\nb}"));
    assert_eq!(filtered("x{p=5}y"), w("xy"));
}

#[test]
fn common_filter_removes_standalone_tags() {
    assert_eq!(
        filtered("x{done}y{p}n{noalt}{w=5}{fast}{clear}{space=2}{vspace=1}"),
        w("xyn")
    );
    assert_eq!(filtered("z{image=assets/x.png}!"), w("z!"));
    assert_eq!(filtered("a{b}中{/b}"), w("a中"));
}

#[test]
fn common_filter_unwraps_ruby_traces() {
    assert_eq!(filtered("漢{rb}字{rb}{rt}かんじ{rt}"), w("漢字"));
    assert_eq!(filtered("漢{rby}字{rby}{rty}かんじ{rty}"), w("漢字"));
}

#[test]
fn common_filter_escapes_double_braces_last() {
    assert_eq!(filtered("a{{b"), w("a{b"));
}

#[test]
fn find_format_hook_candidate_reports_from_unicode_address_when_present() {
    let input = ExportEvidence::new(
        Architecture::X86,
        [
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_Format", 0x1000),
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_FromObject", 0x2000),
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_FromUnicode", 0x3000),
        ],
    );
    let found = find_format_hook_candidate(&input).expect("format hook found");
    assert_eq!(found.candidate.address, 0x1000);
    assert_eq!(found.from_unicode, Some(0x3000));
    assert!(
        found
            .candidate
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );
}

#[test]
fn find_format_hook_candidate_is_none_when_from_object_missing() {
    let input = ExportEvidence::new(
        Architecture::X86,
        [ExportSymbol::new(
            "python27.dll",
            "PyUnicodeUCS2_Format",
            0x1000,
        )],
    );
    assert!(find_format_hook_candidate(&input).is_none());
}

#[test]
fn find_format_hook_candidate_embed_not_able_without_from_unicode() {
    let input = ExportEvidence::new(
        Architecture::X86,
        [
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_Format", 0x1000),
            ExportSymbol::new("python27.dll", "PyUnicodeUCS2_FromObject", 0x2000),
        ],
    );
    let found = find_format_hook_candidate(&input).expect("format hook found");
    assert_eq!(found.from_unicode, None);
    assert!(
        !found
            .candidate
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );
}

#[test]
fn python2_embed_callback_calls_from_unicode_and_writes_platform_op() {
    use std::sync::atomic::AtomicIsize;

    static LAST_LEN: AtomicIsize = AtomicIsize::new(-1);
    static LAST_FIRST_UNIT: AtomicUsize = AtomicUsize::new(0);
    static FAKE_RETURN: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn fake_from_unicode(ptr: *const u16, len: isize) -> usize {
        LAST_LEN.store(len, Ordering::Relaxed);
        let first = if len > 0 { unsafe { *ptr as usize } } else { 0 };
        LAST_FIRST_UNIT.store(first, Ordering::Relaxed);
        FAKE_RETURN.load(Ordering::Relaxed)
    }

    let context: HookContext = unsafe { std::mem::zeroed() };
    let config = HookConfig::python2(Architecture::X64, true);
    let units = [b'a' as u16, 0x3069];
    let translated: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();

    PY2_FROM_UNICODE.store(0, Ordering::Relaxed);
    assert!(python2_embed_callback(&config, &context, &translated).is_none());

    set_py2_from_unicode(fake_from_unicode as *const () as usize);

    FAKE_RETURN.store(0, Ordering::Relaxed);
    assert!(python2_embed_callback(&config, &context, &translated).is_none());
    assert_eq!(LAST_LEN.load(Ordering::Relaxed), units.len() as isize);
    assert_eq!(LAST_FIRST_UNIT.load(Ordering::Relaxed), units[0] as usize);

    FAKE_RETURN.store(0x1234, Ordering::Relaxed);
    let result =
        python2_embed_callback(&config, &context, &translated).expect("nonzero object writes op");
    if cfg!(target_arch = "x86_64") {
        assert_eq!(
            result.ops,
            vec![EmbedOp::RegisterValue {
                register: Register::Rcx,
                value: 0x1234,
            }]
        );
    } else if cfg!(target_arch = "x86") {
        let expected_address = context.stack as usize + 4;
        assert_eq!(
            result.ops,
            vec![EmbedOp::InPlace {
                address: expected_address,
                bytes: 0x1234usize.to_ne_bytes().to_vec(),
            }]
        );
    }

    PY2_FROM_UNICODE.store(0, Ordering::Relaxed);
}
