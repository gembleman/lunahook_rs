use super::*;
use crate::engine::test_support::executable;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_uses_file_based_custom_check() {
    let adapter = LightVnAdapter;

    let any = DetectionEvidence::new(Architecture::X64, ["Data/Scripts/title.txt"]);
    assert_eq!(adapter.detect(&any), DetectionResult::Match);
    let data_glob = DetectionEvidence::new(Architecture::X64, ["Data/data1.vndat"]);
    assert_eq!(adapter.detect(&data_glob), DetectionResult::Match);

    let all = DetectionEvidence::new(
        Architecture::X64,
        [
            "LightTests.exe",
            "BugTrap.dll",
            "libGLESv2.dll",
            "libEGL.dll",
        ],
    );
    assert_eq!(adapter.detect(&all), DetectionResult::Match);

    let partial_all = DetectionEvidence::new(Architecture::X64, ["LightTests.exe"]);
    assert_eq!(adapter.detect(&partial_all), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn discover_runs_first_three_eagerly_and_concatenates() {
    let mut bytes = vec![0x41u8; 0x200];

    bytes[0x10..0x14].copy_from_slice(&CC_CC_CC_CC);
    bytes[0x20..0x20 + LIGHTVN_1_SIGNATURE.len()].copy_from_slice(&LIGHTVN_1_SIGNATURE);

    bytes[0x7c..0x80].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    bytes[0x90..0x90 + LIGHTVN_PARSE_SIGNATURE.len()].copy_from_slice(&LIGHTVN_PARSE_SIGNATURE);

    let string_addr = 0x100c0usize;
    let mut string_bytes = Vec::new();
    for unit in XREF_CHECK_STRINGS[0] {
        string_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes[0xc0..0xc0 + string_bytes.len()].copy_from_slice(&string_bytes);
    bytes[0x120..0x123].copy_from_slice(&[0x48, 0x8d, 0x0d]);
    let disp = (string_addr as i64 - (0x10120 + 7)) as i32;
    bytes[0x123..0x127].copy_from_slice(&disp.to_le_bytes());

    let input = ScanEvidence::new(Architecture::X64, [executable(0x10000, bytes)]);
    let candidates = LightVnAdapter.discover(&input).candidates().to_vec();
    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert!(names.contains(&"LightVN"));
    assert!(names.contains(&"Light.VN.16"));
    assert!(names.contains(&"Light.VN.12"));

    assert!(!names.contains(&"LightVN2"));

    let hook1 = candidates
        .iter()
        .find(|c| c.config.name == "LightVN")
        .unwrap();
    assert_eq!(hook1.address, 0x10014);
    assert_eq!(
        hook1.config.extraction.indirect,
        Indirection::Indirect { index: 0 }
    );
}

#[test]
fn discover_falls_back_to_2_when_first_three_fail() {
    let mut bytes = vec![0x41u8; 0x80];
    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    bytes[0x20..0x20 + LIGHTVN_2_SIGNATURE.len()].copy_from_slice(&LIGHTVN_2_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = LightVnAdapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "LightVN2");
    assert_eq!(candidates[0].address, 0x1010);
}

#[test]
fn xref_searches_the_diagnostic_strings_without_nul_across_all_ranges() {
    for check_string in XREF_CHECK_STRINGS {
        assert_ne!(
            check_string.last().copied(),
            Some(0),
            "the needle must not carry a NUL terminator"
        );
    }

    let mut data = vec![0x41u8; 0x100];
    let mut string_bytes = Vec::new();
    for unit in XREF_CHECK_STRINGS[1] {
        string_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    data[0x40..0x40 + string_bytes.len()].copy_from_slice(&string_bytes);
    let data_range = ScanRange::new(0x3000_0000, data, false).unwrap();
    let string_addr = 0x3000_0040usize;

    let mut code = vec![0x41u8; 0x100];
    code[0x7c..0x80].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    code[0x90..0x93].copy_from_slice(&[0x48, 0x8d, 0x0d]);
    let disp = (string_addr as i64 - (0x2000_0090 + 7)) as i32;
    code[0x93..0x97].copy_from_slice(&disp.to_le_bytes());
    let code_range = ScanRange::new(0x2000_0000, code, true).unwrap();

    let input = ScanEvidence::new(Architecture::X64, [data_range, code_range]);
    let candidates = LightVnAdapter.discover_xref(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Light.VN.12");
    assert_eq!(candidates[0].address, 0x2000_0080);
}

#[test]
fn commonfilter_collapses_dashes_ruby_and_newlines() {
    let hp = HookParam::new(0);
    let wide: Vec<u16> = "前--後[瀟洒]<しょうしゃ>な\\n改行\n終"
        .encode_utf16()
        .collect();
    let mut buffer = FilterBuffer::from_utf16(&wide);
    lightvn_commonfilter(&mut buffer, &hp);
    let out = String::from_utf16_lossy(&buffer.as_utf16());
    assert_eq!(out, "前後瀟洒な改行終");
}

#[test]
fn one_filter_drops_trailing_backslash_w() {
    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_utf16(&"テキスト\\w".encode_utf16().collect::<Vec<_>>());
    lightvn_1_filter(&mut buffer, &hp);
    assert_eq!(String::from_utf16_lossy(&buffer.as_utf16()), "テキスト");
}

#[test]
fn two_filter_drops_ascii_and_asset_paths() {
    let hp = HookParam::new(0);
    let mut ascii = FilterBuffer::from_utf16(&"hello world".encode_utf16().collect::<Vec<_>>());
    lightvn_2_filter(&mut ascii, &hp);
    assert!(ascii.is_empty());

    let mut path =
        FilterBuffer::from_utf16(&"load Data/script.rpy".encode_utf16().collect::<Vec<_>>());
    lightvn_2_filter(&mut path, &hp);
    assert!(path.is_empty());

    let mut text = FilterBuffer::from_utf16(
        &"高架下[瀟洒]<しょうしゃ>な店内"
            .encode_utf16()
            .collect::<Vec<_>>(),
    );
    lightvn_2_filter(&mut text, &hp);
    assert_eq!(
        String::from_utf16_lossy(&text.as_utf16()),
        "高架下瀟洒な店内"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn parse_text_fun_reads_text_union_and_sets_split() {
    use crate::context::X64HookContext;

    let mut union_bytes = [0u8; 0x20];
    let inline = ['\\' as u16, 'n' as u16, 'a' as u16, 'b' as u16];
    for (i, unit) in inline.iter().enumerate() {
        union_bytes[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    union_bytes[0x10..0x18].copy_from_slice(&2u64.to_le_bytes());
    union_bytes[0x18..0x20].copy_from_slice(&4u64.to_le_bytes());
    let mut context: X64HookContext = unsafe { std::mem::zeroed() };
    context.rdx = union_bytes.as_ptr() as usize;

    let hp = HookParam::new(0);
    let mut split = None;
    let mut buffer = FilterBuffer::from_bytes(b"stale");
    lightvn_parse_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_utf16(), vec!['\\' as u16, 'n' as u16]);

    assert_eq!(split, Some(1));
}
