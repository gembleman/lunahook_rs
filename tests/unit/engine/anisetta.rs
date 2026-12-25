use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_pd_or_pb() {
    let adapter = AnisettaAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["data.pd"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let input2 = DetectionEvidence::new(Architecture::X86, vec!["save.pb"]);
    assert_eq!(adapter.detect(&input2), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function() {
    let adapter = AnisettaAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x10;
    let sig = [
        0xF7, 0xD8, 0x1B, 0xC0, 0x25, 0x58, 0x02, 0x00, 0x00, 0x05, 0x90, 0x01, 0x00, 0x00,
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
    assert_eq!(candidates[0].config.name, "Anisetta");
}
