use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_archive_dat() {
    let adapter = AbaloneAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Archive.dat"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["other.bin"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_finds_hook_at_match_plus_four() {
    let adapter = AbaloneAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0x8B, 0x44, 0x24, 0x10, 0x80, 0x38, 0x00, 0x74, 0x90, 0x90, 0x90, 0x90,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00400000 + off + 4);
    assert_eq!(candidates[0].config.name, "Abalone");
}
