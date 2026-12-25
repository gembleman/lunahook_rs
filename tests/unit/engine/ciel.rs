use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_kidoku_dat() {
    let adapter = CielAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["sys/kidoku.dat"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_raw_match_address() {
    let adapter = CielAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0x50, 0xE8, 0x11, 0x22, 0x33, 0x44, 0x83, 0xC4, 0x04, 0x85, 0xC0, 0x74, 0x32, 0x81, 0x7C,
        0x24, 0x10, 0xFE, 0x03, 0x00, 0x00,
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
    assert_eq!(candidates[0].config.name, "Ciel");
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn filter_drops_single_byte_text() {
    let mut one = FilterBuffer::from_bytes(b"A");
    let mut two = FilterBuffer::from_bytes(b"ab");
    ciel_filter(&mut one, &HookParam::default());
    ciel_filter(&mut two, &HookParam::default());
    assert!(one.is_empty());
    assert_eq!(two.as_bytes(), b"ab");
}
