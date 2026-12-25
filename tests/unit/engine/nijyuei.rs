use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_nijyuei_kpd() {
    let adapter = NijyueiAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Nijyuei.kpd"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_at_match_plus_five() {
    let adapter = NijyueiAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0xE8, 0x11, 0x22, 0x33, 0x44, 0x85, 0xC0, 0x0F, 0x85, 0x55, 0x66, 0x77, 0x88, 0x5F, 0x5E,
        0x5D, 0x5B, 0x81, 0xC4, 0x0C, 0x01, 0x00, 0x00, 0xC3,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00400000 + off + 5);
    assert_eq!(candidates[0].config.name, "Nijyuei");
}
