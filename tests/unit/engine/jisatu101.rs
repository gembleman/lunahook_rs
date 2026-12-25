use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_101_exe() {
    let adapter = Jisatu101Adapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["101.exe"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function() {
    let adapter = Jisatu101Adapter;
    let base = 0x00400000usize;
    let entry = base + 0x10;
    let sig = [
        0x8B, 0x44, 0x24, 0x10, 0x66, 0x0F, 0xB6, 0x08, 0x66, 0x0F, 0xB6, 0x50, 0x01, 0xC1, 0xE1,
        0x08, 0x03, 0xCA, 0x66, 0x81, 0xF9, 0x0A, 0x0D, 0x74,
    ];
    let mut bytes = vec![0x41; 0x80];

    bytes[entry - base - 4..entry - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);

    let sig_off = entry - base + 0x10;
    bytes[sig_off..sig_off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, entry);
    assert_eq!(candidates[0].config.name, "Jisatu101");
}
