use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_three_pak() {
    let adapter = InterludeAdapter;
    let full = vec!["script.pak", "system.pak", "title.pak"];
    let input = DetectionEvidence::new(Architecture::X86, full);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["script.pak"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_raw_match_address() {
    let adapter = InterludeAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0x83, 0xEC, 0x10, 0x8B, 0x44, 0x24, 0x24, 0x3D, 0x20, 0x80, 0x00, 0x00, 0xC7, 0x04, 0x24,
        0xE0, 0xE0, 0xE0, 0x00, 0xC7, 0x44, 0x24, 0x04, 0xE0, 0xE0, 0xE0, 0x20, 0xC7, 0x44, 0x24,
        0x08, 0xE0, 0xE0, 0xE0, 0x40, 0xC7, 0x44, 0x24, 0x0C, 0xE0, 0xE0, 0xE0, 0x80,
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
    assert_eq!(candidates[0].config.name, "Interlude");
}
