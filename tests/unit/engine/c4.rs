use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_c4_or_xex() {
    let adapter = C4Adapter;
    let c4 = DetectionEvidence::new(Architecture::X86, vec!["C4.EXE"]);
    assert_eq!(adapter.detect(&c4), DetectionResult::Match);
    let xex = DetectionEvidence::new(Architecture::X86, vec!["XEX.EXE"]);
    assert_eq!(adapter.detect(&xex), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_raw_match_address() {
    let adapter = C4Adapter;
    let mut code = vec![0x90; 0x20];
    let sig = [0x8A, 0x10, 0x40, 0x80, 0xFA, 0x5F, 0x88, 0x15];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00400000 + off);
    assert_eq!(candidates[0].config.name, "C4");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Eax)
    );
}
