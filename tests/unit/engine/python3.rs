use super::*;
use crate::engine::config::{EmbedOp, Register};
use crate::engine::{ExportEvidence, ExportSymbol};

struct MapMem(Vec<(usize, Vec<u8>)>);

impl MemoryReader for MapMem {
    fn read(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        self.0
            .iter()
            .find(|(base, _)| *base == addr)
            .and_then(|(_, bytes)| {
                if bytes.len() < len {
                    None
                } else {
                    Some(bytes[..len].to_vec())
                }
            })
    }
}

fn no_reader() -> MapMem {
    MapMem(Vec::new())
}

fn unicode_fixture(
    ptr_width: usize,
    kind: u8,
    compact: bool,
    ascii: bool,
    units: &[u32],
) -> Vec<u8> {
    assert!(compact, "use non_compact_fixture for the pointer form");
    let mut bytes = vec![0u8; ptr_width * 9];

    let mut state = 0u8;
    state |= kind << 2;
    state |= (compact as u8) << 5;
    state |= (ascii as u8) << 6;
    bytes[ptr_width * 4] = state;

    match ptr_width {
        8 => bytes[ptr_width * 2..ptr_width * 2 + 8]
            .copy_from_slice(&(units.len() as i64).to_le_bytes()),
        _ => bytes[ptr_width * 2..ptr_width * 2 + 4]
            .copy_from_slice(&(units.len() as i32).to_le_bytes()),
    }

    let data_offset = if ascii { ptr_width * 6 } else { ptr_width * 9 };
    for &unit in units {
        match kind {
            1 => bytes.push(unit as u8),
            2 | 0 => {
                let u = unit as u16;
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            _ => bytes.extend_from_slice(&unit.to_le_bytes()),
        }
    }

    let data = bytes.split_off(ptr_width * 9);
    bytes.truncate(data_offset);
    bytes.extend_from_slice(&data);
    bytes
}

fn non_compact_fixture(
    ptr_width: usize,
    kind: u8,
    units: &[u32],
    data_ptr: usize,
) -> (Vec<u8>, Vec<u8>) {
    let mut object = vec![0u8; ptr_width * 10];

    object[ptr_width * 4] = kind << 2;
    match ptr_width {
        8 => object[ptr_width * 2..ptr_width * 2 + 8]
            .copy_from_slice(&(units.len() as i64).to_le_bytes()),
        _ => object[ptr_width * 2..ptr_width * 2 + 4]
            .copy_from_slice(&(units.len() as i32).to_le_bytes()),
    }

    match ptr_width {
        8 => object[ptr_width * 9..ptr_width * 9 + 8]
            .copy_from_slice(&(data_ptr as u64).to_le_bytes()),
        _ => object[ptr_width * 9..ptr_width * 9 + 4]
            .copy_from_slice(&(data_ptr as u32).to_le_bytes()),
    }
    let mut buffer = Vec::new();
    for &unit in units {
        match kind {
            1 => buffer.push(unit as u8),
            2 | 0 => buffer.extend_from_slice(&(unit as u16).to_le_bytes()),
            _ => buffer.extend_from_slice(&unit.to_le_bytes()),
        }
    }
    (object, buffer)
}

#[test]
fn parses_compact_ascii_one_byte() {
    let fixture = unicode_fixture(4, 1, true, true, &['h' as u32, 'i' as u32]);
    let text = parse_py_unicode_object(&fixture, 4, &no_reader()).expect("parses");
    assert_eq!(text.kind, PyUnicodeKind::OneByte);
    assert_eq!(text.units, vec!['h' as u32, 'i' as u32]);
    assert!(!text.split);
}

#[test]
fn parses_compact_two_byte_and_four_byte_at_both_widths() {
    for w in [4usize, 8usize] {
        let two = unicode_fixture(w, 2, true, false, &[0x3042, 0x3044]);
        let text = parse_py_unicode_object(&two, w, &no_reader()).expect("2-byte parses");
        assert_eq!(text.kind, PyUnicodeKind::TwoByte);
        assert_eq!(text.units, vec![0x3042, 0x3044]);

        let four = unicode_fixture(w, 4, true, false, &[0x1F600]);
        let text = parse_py_unicode_object(&four, w, &no_reader()).expect("4-byte parses");
        assert_eq!(text.kind, PyUnicodeKind::FourByte);
        assert_eq!(text.units, vec![0x1F600]);
    }
}

#[test]
fn parses_non_compact_objects_through_the_data_union_pointer() {
    for w in [4usize, 8usize] {
        let (object, buffer) = non_compact_fixture(w, 2, &['a' as u32, 'b' as u32], 0x5000);
        let reader = MapMem(vec![(0x5000, buffer)]);
        let text = parse_py_unicode_object(&object, w, &reader).expect("non-compact parses");
        assert_eq!(text.kind, PyUnicodeKind::TwoByte);
        assert_eq!(text.units, vec!['a' as u32, 'b' as u32]);
        assert!(!text.split);
    }
}

#[test]
fn non_compact_null_data_pointer_is_a_decode_failure() {
    let (object, _buffer) = non_compact_fixture(8, 2, &['a' as u32], 0);
    assert!(parse_py_unicode_object(&object, 8, &no_reader()).is_none());

    let (object, _buffer) = non_compact_fixture(8, 2, &['a' as u32], 0x6000);
    assert!(parse_py_unicode_object(&object, 8, &no_reader()).is_none());
}

#[test]
fn wchar_kind_is_treated_as_two_byte() {
    let fixture = unicode_fixture(8, 0, true, false, &[0x3042]);
    let text = parse_py_unicode_object(&fixture, 8, &no_reader()).expect("WCHAR parses");
    assert_eq!(text.kind, PyUnicodeKind::TwoByte);
    assert_eq!(text.units, vec![0x3042]);
}

#[test]
fn checkgood_rejects_specifiers_and_propagates_split() {
    let format = unicode_fixture(8, 2, true, false, &['%' as u32, 's' as u32]);
    assert!(parse_py_unicode_object(&format, 8, &no_reader()).is_none());

    let trailing = unicode_fixture(8, 2, true, false, &[b'5' as u32, b'0' as u32, b'%' as u32]);
    let text = parse_py_unicode_object(&trailing, 8, &no_reader()).expect("trailing % passes");
    assert!(text.split);

    let plain = unicode_fixture(8, 2, true, false, &[0x3042]);
    let text = parse_py_unicode_object(&plain, 8, &no_reader()).expect("plain parses");
    assert!(!text.split);
}

#[test]
fn checkgood_is_sticky_over_later_alphanumerics() {
    for spec in [
        &[b'a' as u32, b'%' as u32, b'd' as u32][..],
        &[b'%' as u32, b'%' as u32, b'd' as u32][..],
        &[b'%' as u32, b'1' as u32][..],
        &[b'%' as u32, b' ' as u32, b's' as u32][..],
    ] {
        let fixture = unicode_fixture(8, 2, true, false, spec);
        assert!(
            parse_py_unicode_object(&fixture, 8, &no_reader()).is_none(),
            "sticky checkgood rejects {spec:?}"
        );
    }

    let ok = unicode_fixture(8, 2, true, false, &[b'%' as u32, b' ' as u32, 0x3069]);
    assert!(parse_py_unicode_object(&ok, 8, &no_reader()).is_some());
}

#[test]
fn checkgood_utf8_mirrors_the_asutf8_branch_over_bytes() {
    assert_eq!(checkgood_utf8(b"hello"), Some(false));
    assert_eq!(checkgood_utf8("50%".as_bytes()), Some(true));
    assert_eq!(checkgood_utf8(b"%s"), None);

    assert_eq!(checkgood_utf8("こん%こん".as_bytes()), Some(true));

    assert_eq!(checkgood_utf8(b"% d"), None);
    assert_eq!(checkgood_utf8(b""), Some(false));
}

#[test]
fn negative_lengths_and_truncated_data_fail() {
    let mut negative = unicode_fixture(8, 2, true, false, &['a' as u32]);
    negative[16..24].copy_from_slice(&(-1i64).to_le_bytes());
    assert!(parse_py_unicode_object(&negative, 8, &no_reader()).is_none());

    let mut truncated = unicode_fixture(8, 4, true, false, &[0x1F600]);
    truncated.truncate(ptr_width_of_9(8));
    assert!(parse_py_unicode_object(&truncated, 8, &no_reader()).is_none());
}

fn ptr_width_of_9(w: usize) -> usize {
    w * 9
}

#[test]
fn to_utf16_normalizes_all_kinds() {
    let one = PyUnicodeText {
        kind: PyUnicodeKind::OneByte,
        units: vec![b'x' as u32],
        split: false,
    };
    assert_eq!(one.to_utf16_units(), vec![b'x' as u16]);

    let two = PyUnicodeText {
        kind: PyUnicodeKind::TwoByte,
        units: vec![0x3042],
        split: false,
    };
    assert_eq!(two.to_utf16_units(), vec![0x3042]);

    let four = PyUnicodeText {
        kind: PyUnicodeKind::FourByte,
        units: vec![0x3042, 0x1F600, 0x110000],
        split: false,
    };
    assert_eq!(four.to_utf16_units(), vec![0x3042, 0xD83D, 0xDE00, 0xFFFD]);
}

#[test]
fn config_preserves_flags_and_text_fun() {
    let embed = HookConfig::python3(true);
    assert_eq!(embed.architecture, Architecture::X64);
    assert_eq!(
        embed.hook_type,
        HookType::NO_CONTEXT
            | HookType::USING_STRING
            | HookType::FULL_STRING
            | HookType::CODEC_UTF16
            | HookType::EMBED_ABLE
    );
    assert_eq!(embed.extraction.source.hook_offset(), Some(0));
    assert_eq!(embed.extraction.encoding, SourceEncoding::Utf16);
    assert!(embed.text_fun.is_some());

    assert!(embed.filter.is_some());
    let param = embed.hook_param(0x1000).unwrap();
    assert_eq!(&param.name[..8], b"python3\0");

    let plain = HookConfig::python3(false);
    assert_eq!(
        plain.hook_type,
        HookType::NO_CONTEXT
            | HookType::USING_STRING
            | HookType::FULL_STRING
            | HookType::CODEC_UTF16
    );
}

#[test]
fn discover_resolves_pyunicode_format_from_python3_modules() {
    let adapter = Python3Adapter;
    for module in ["python310.dll", "libpython3.12.dll", "PYTHON39.DLL"] {
        let input = ExportEvidence::new(
            Architecture::X64,
            [
                ExportSymbol::new(module, "PyUnicode_Format", 0x1000),
                ExportSymbol::new(module, "PyUnicode_FromKindAndData", 0x2000),
            ],
        );
        let candidates = adapter.discover(&input).candidates().to_vec();
        assert_eq!(candidates.len(), 1, "module {module}");
        assert_eq!(candidates[0].address, 0x1000);
        assert_eq!(candidates[0].config.name, "python3");
        assert!(
            candidates[0]
                .config
                .hook_type
                .contains(HookType::EMBED_ABLE)
        );
    }
}

#[test]
fn discover_embed_gates_on_fromkindanddata_resolution() {
    let adapter = Python3Adapter;
    let absent = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "python310.dll",
            "PyUnicode_Format",
            0x1000,
        )],
    );
    let candidates = adapter.discover(&absent).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert!(
        !candidates[0]
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );

    let other_module = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("python310.dll", "PyUnicode_Format", 0x1000),
            ExportSymbol::new("python39.dll", "PyUnicode_FromKindAndData", 0x2000),
        ],
    );
    let candidates = adapter.discover(&other_module).candidates().to_vec();
    assert!(
        !candidates[0]
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );
}

#[test]
fn python3_module_match_enumerates_minors_zero_through_twenty() {
    let adapter = Python3Adapter;
    let edge = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("python320.dll", "PyUnicode_Format", 0x1000),
            ExportSymbol::new("libpython3.0.dll", "PyUnicode_Format", 0x2000),
        ],
    );

    let candidates = adapter.discover(&edge).candidates().to_vec();
    assert_eq!(candidates[0].address, 0x1000);

    let out_of_range = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "python399.dll",
            "PyUnicode_Format",
            0x1000,
        )],
    );
    assert_eq!(adapter.discover(&out_of_range), DiscoveryResult::NoMatch);
    let lib_out_of_range = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("libpython3.dll", "PyUnicode_Format", 0x1000),
            ExportSymbol::new("libpython3.21.dll", "PyUnicode_Format", 0x2000),
        ],
    );
    assert_eq!(
        adapter.discover(&lib_out_of_range),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_is_no_match_for_wrong_symbol_or_module() {
    let adapter = Python3Adapter;
    let wrong_symbol = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "python310.dll",
            "PyUnicode_FromString",
            0x1000,
        )],
    );
    assert_eq!(adapter.discover(&wrong_symbol), DiscoveryResult::NoMatch);
    let wrong_module = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("kernel32.dll", "PyUnicode_Format", 0x1000),
            ExportSymbol::new("python27.dll", "PyUnicode_Format", 0x2000),
        ],
    );
    assert_eq!(adapter.discover(&wrong_module), DiscoveryResult::NoMatch);
}

#[test]
fn find_format_hook_candidate_reports_from_kind_and_data_address_when_present() {
    let input = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("python310.dll", "PyUnicode_Format", 0x1000),
            ExportSymbol::new("python310.dll", "PyUnicode_FromKindAndData", 0x2000),
        ],
    );
    let found = find_format_hook_candidate(&input).expect("format hook found");
    assert_eq!(found.candidate.address, 0x1000);
    assert_eq!(found.from_kind_and_data, Some(0x2000));
    assert!(
        found
            .candidate
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );
}

#[test]
fn find_format_hook_candidate_embed_not_able_without_from_kind_and_data() {
    let input = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "python310.dll",
            "PyUnicode_Format",
            0x1000,
        )],
    );
    let found = find_format_hook_candidate(&input).expect("format hook found");
    assert_eq!(found.from_kind_and_data, None);
    assert!(
        !found
            .candidate
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );
}

#[test]
fn find_format_hook_candidate_is_none_for_wrong_symbol() {
    let input = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "python310.dll",
            "PyUnicode_FromString",
            0x1000,
        )],
    );
    assert!(find_format_hook_candidate(&input).is_none());
}

#[test]
fn python3_embed_callback_calls_from_kind_and_data_and_writes_platform_op() {
    use std::sync::atomic::{AtomicI32, AtomicIsize};

    static LAST_KIND: AtomicI32 = AtomicI32::new(-1);
    static LAST_LEN: AtomicIsize = AtomicIsize::new(-1);
    static LAST_FIRST_UNIT: AtomicUsize = AtomicUsize::new(0);
    static LAST_THIRD_UNIT: AtomicUsize = AtomicUsize::new(0);
    static FAKE_RETURN: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn fake_from_kind_and_data(
        kind: i32,
        data: *const std::ffi::c_void,
        len: isize,
    ) -> usize {
        LAST_KIND.store(kind, Ordering::Relaxed);
        LAST_LEN.store(len, Ordering::Relaxed);
        let units = unsafe { std::slice::from_raw_parts(data as *const u32, len.max(0) as usize) };
        LAST_FIRST_UNIT.store(
            units.first().copied().unwrap_or(0) as usize,
            Ordering::Relaxed,
        );
        LAST_THIRD_UNIT.store(
            units.get(2).copied().unwrap_or(0) as usize,
            Ordering::Relaxed,
        );
        FAKE_RETURN.load(Ordering::Relaxed)
    }

    let context: HookContext = unsafe { std::mem::zeroed() };
    let config = HookConfig::python3(true);
    let units = [b'a' as u16, 0x3069, 0xd83d, 0xde00];
    let translated: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();

    PY3_FROM_KIND_AND_DATA.store(0, Ordering::Relaxed);
    assert!(python3_embed_callback(&config, &context, &translated).is_none());

    set_py3_from_kind_and_data(fake_from_kind_and_data as *const () as usize);

    FAKE_RETURN.store(0, Ordering::Relaxed);
    assert!(python3_embed_callback(&config, &context, &translated).is_none());
    assert_eq!(LAST_KIND.load(Ordering::Relaxed), PYUNICODE_4BYTE_KIND);
    assert_eq!(LAST_LEN.load(Ordering::Relaxed), 3);
    assert_eq!(LAST_FIRST_UNIT.load(Ordering::Relaxed), b'a' as usize);
    assert_eq!(LAST_THIRD_UNIT.load(Ordering::Relaxed), 0x1f600);

    FAKE_RETURN.store(0x1234, Ordering::Relaxed);
    let result = python3_embed_callback(&config, &context, &translated);
    if cfg!(target_arch = "x86_64") {
        assert_eq!(
            result.expect("nonzero object writes op").ops,
            vec![EmbedOp::RegisterValue {
                register: Register::Rcx,
                value: 0x1234,
            }]
        );
    } else {
        assert!(result.is_none());
    }

    PY3_FROM_KIND_AND_DATA.store(0, Ordering::Relaxed);
}
