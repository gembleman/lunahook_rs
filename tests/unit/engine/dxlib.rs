use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_bcx() {
    let adapter = DxLibAdapter;
    let input_bcx = DetectionEvidence::new(Architecture::X86, vec!["game.bcx"]);
    assert_eq!(adapter.detect(&input_bcx), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["data.bin"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["game.bcx"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_dxlib_signature() {
    let adapter = DxLibAdapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0xF7, 0xC6, 0x03, 0x00, 0x00, 0x00, 0x75, 0x10, 0x8B, 0xD9, 0xC1, 0xE9, 0x02, 0x75, 0x20,
        0xEB, 0x30,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "DxLib");
    assert_eq!(candidates[0].address, 0x00400000 + off);
}
