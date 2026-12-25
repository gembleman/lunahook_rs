use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_three_game_files() {
    let adapter = MbstruthAdapter;
    let full = vec!["game.001", "game.002", "game.dat"];
    let input = DetectionEvidence::new(Architecture::X86, full);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["game.dat"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_raw_match_address() {
    let adapter = MbstruthAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0x55, 0x8B, 0xEC, 0x81, 0xC4, 0x10, 0x00, 0x00, 0x00, 0x53, 0x56, 0x57, 0x33, 0xDB, 0x89,
        0x9D, 0x10, 0x00, 0x00, 0x00, 0x89, 0x4D, 0x10, 0x8B, 0xF2, 0x89, 0x45, 0x10, 0x8B, 0x5D,
        0x08, 0x33, 0xC0, 0x55, 0x68, 0x10, 0x00, 0x00, 0x00, 0x64, 0xFF, 0x30, 0x64, 0x89, 0x20,
        0x8B, 0x45, 0x0C,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00400000 + off);
    assert_eq!(candidates[0].config.name, "MBSTRUTH");
}
