use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_script_arc() {
    let adapter = AxlAdapter;
    let input_arc = DetectionEvidence::new(Architecture::X86, vec!["script.arc"]);
    assert_eq!(adapter.detect(&input_arc), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["data.bin"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["script.arc"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_tailwind_signature() {
    let adapter = AxlAdapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0x55, 0x8B, 0xEC, 0x56, 0x8B, 0xF0, 0x3B, 0x9E, 0x8C, 0xF8, 0x00, 0x00, 0x57,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "TAILWIND");
    assert_eq!(candidates[0].address, 0x00400000 + off);
}
