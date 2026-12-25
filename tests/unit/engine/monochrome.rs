use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_uses_version_resource_strings() {
    let adapter = MonochromeAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["any.exe"])),
        DetectionResult::NoMatch
    );
    let resource = DetectionEvidence::new(Architecture::X86, ["game.exe"])
        .with_string_file_info(["PANDA HOUSE", "Monochrome"]);
    assert_eq!(adapter.detect(&resource), DetectionResult::Match);
    let elsewhere = DetectionEvidence::new(Architecture::X86, ["game.exe"])
        .with_resource_strings(["PANDA HOUSE", "Monochrome"]);
    assert_eq!(adapter.detect(&elsewhere), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn h1_hooks_the_strncpy_clone_in_place() {
    let adapter = MonochromeAdapter;
    let mut bytes = vec![0x41; 0x800];
    let sig = crate::discovery::BytePattern::must_parse(SIG);
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[0x300 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![range.clone()]),
        None,
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10300);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 8);
            assert!(param.flags.contains(HookType::FULL_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn fallback_uses_gettextentattpointa_iat_anchor() {
    let adapter = MonochromeAdapter;
    let mut bytes = vec![0x41; 0x800];

    bytes[0x21c..0x220].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let ext_text = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, ext_text);
    let slot_le = (slot as u32).to_le_bytes();

    bytes[0x240..0x246]
        .copy_from_slice(&[0xff, 0x15, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(ext_text),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10220);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -16);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn fallback_nomatch_without_export_or_dispatch() {
    let adapter = MonochromeAdapter;
    let bytes = vec![0x41; 0x400];
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let scan = ScanEvidence::new(Architecture::X86, vec![range.clone()]);
    assert!(matches!(
        adapter.discover_with_export(&scan, None),
        DiscoveryResult::NoMatch
    ));

    assert!(matches!(
        adapter.discover_with_export(&scan, Some(0x7000_0000)),
        DiscoveryResult::NoMatch
    ));
}

#[test]
fn h1_filter_drops_ascii_and_suffix_lines() {
    use crate::filters::FilterBuffer;
    let hp = HookParam::default();

    let mut ascii = FilterBuffer::from_bytes(b"ASCII");
    monochrome_h1_filter(&mut ascii, &hp);
    assert!(ascii.as_bytes().is_empty());

    let mut first = FilterBuffer::from_bytes(&[0x82, 0x5e, 0x01, 0x82, 0xa0]);
    monochrome_h1_filter(&mut first, &hp);
    assert_eq!(first.as_bytes(), &[0x82, 0x5e, 0x01, 0x82, 0xa0]);

    let mut dup = FilterBuffer::from_bytes(&[0x01, 0x82, 0xa0]);
    monochrome_h1_filter(&mut dup, &hp);
    assert!(dup.as_bytes().is_empty());
}
