use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_script_ysb() {
    let adapter = KissAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["GameData/script.ysb"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_raw_match_address() {
    let adapter = KissAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0xC1, 0xE9, 0x02, 0xF3, 0xA5, 0x8B, 0xCA, 0x55, 0x83, 0xE1, 0x03, 0xF3, 0xA4, 0x8D, 0x4C,
        0x24, 0x18, 0xE8, 0x11, 0x22, 0x33, 0x44, 0x8B, 0x0D, 0x11, 0x22, 0x33, 0x44,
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
    assert_eq!(candidates[0].config.name, "KISS");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Esi)
    );
}
