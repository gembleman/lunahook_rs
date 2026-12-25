use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_data_dat_glob() {
    let adapter = ValkyriaAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["data05-00.dat"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_reverse_finds_aligned_seh_prologue() {
    let adapter = ValkyriaAdapter;
    let base = 0x00400000usize;
    let text_extent = 0x7777_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, text_extent);
    let mut bytes = vec![0x41; 0x1000];

    let disp_off = 0x300usize;
    let dispatch = [
        0xFF,
        0x15,
        (slot & 0xff) as u8,
        ((slot >> 8) & 0xff) as u8,
        ((slot >> 16) & 0xff) as u8,
        ((slot >> 24) & 0xff) as u8,
    ];
    bytes[disp_off..disp_off + 6].copy_from_slice(&dispatch);

    let seh = [
        0x6A, 0xFF, 0x68, 0x11, 0x22, 0x33, 0x44, 0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x50, 0x81,
        0xEC, 0x11, 0x22, 0x33, 0x44, 0xA1, 0x11, 0x22, 0x33, 0x44,
    ];
    bytes[0x200..0x200 + seh.len()].copy_from_slice(&seh);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = adapter.discover_with_export(&input, Some(text_extent));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200);
    assert_eq!(candidates[0].config.name, "VALKYRIA");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5)))
    );
}
