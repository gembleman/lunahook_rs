use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_dat_pac() {
    let adapter = GigaAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Dat/script.pac"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function() {
    let adapter = GigaAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x10;
    let sig = [
        0xE8, 0x11, 0x22, 0x33, 0x44, 0x83, 0xC4, 0x10, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x81, 0xC4,
        0x00, 0x10, 0x00, 0x00, 0xC3,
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
    assert_eq!(candidates[0].config.name, "Giga");
}
