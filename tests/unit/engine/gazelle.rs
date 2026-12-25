use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_nnndir_txt() {
    let adapter = GazelleAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["nnndir/01.txt"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_follows_call_without_prologue_probe_to_slot5() {
    let adapter = GazelleAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x800];

    bytes[0x200..0x207].copy_from_slice(&[0x68, 0xE8, 0x03, 0x00, 0x00, 0x6A, 0x00]);
    bytes[0x207] = 0xE8;

    let call_site_after = base + 0x208;
    let rel = (base + 0x400) as u32 - call_site_after as u32;
    bytes[0x208..0x20c].copy_from_slice(&rel.to_le_bytes());
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x400);
    let config = candidates[0].config;

    assert_eq!(
        config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5)))
    );
    assert!(config.text_fun.is_some());
}

#[test]
fn discover_with_prologue_probe_selects_slot6() {
    let adapter = GazelleAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x800];
    bytes[0x200..0x207].copy_from_slice(&[0x68, 0xE8, 0x03, 0x00, 0x00, 0x6A, 0x00]);
    bytes[0x207] = 0xE8;
    let call_site_after = base + 0x208;
    let rel = (base + 0x400) as u32 - call_site_after as u32;
    bytes[0x208..0x20c].copy_from_slice(&rel.to_le_bytes());

    bytes[0x400..0x403].copy_from_slice(&[0x83, 0xEC, 0x1C]);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x400);
    let config = candidates[0].config;

    assert_eq!(
        config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6)))
    );
}
