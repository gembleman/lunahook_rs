use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_fastdata_arc() {
    let adapter = XbangbangAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["fastdata.arc"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_without_export_is_nomatch() {
    let adapter = XbangbangAdapter;
    let range = ScanRange::new(0x00400000, vec![0x41; 0x100], true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn discover_resolves_iat_dispatch_to_enclosing_function() {
    let adapter = XbangbangAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x10;

    let text_extent = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, text_extent);
    let mut bytes = vec![0x41; 0x80];
    bytes[entry - base - 4..entry - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let dispatch = [
        0xFF,
        0x15,
        (slot & 0xff) as u8,
        ((slot >> 8) & 0xff) as u8,
        ((slot >> 16) & 0xff) as u8,
        ((slot >> 24) & 0xff) as u8,
    ];
    let dispatch_off = entry - base + 0x10;
    bytes[dispatch_off..dispatch_off + 6].copy_from_slice(&dispatch);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = adapter.discover_with_export(&input, Some(text_extent));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, entry);
    assert_eq!(candidates[0].config.name, "Xbangbang");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
    );
}
