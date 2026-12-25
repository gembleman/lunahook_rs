use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_rvk5() {
    let adapter = CisLugIAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "chara.rvk5",
            "back.rvk5",
            "bgm.rvk5",
            "container1.rvk5",
            "script/x.rvk5",
            "Sgr/y.rvk5",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["chara.rvk5"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_raw_match_address() {
    let adapter = CisLugIAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x51, 0x8B, 0x45, 0x14, 0x8B, 0x4D, 0x08, 0x56, 0x85, 0xC0,
        0x75, 0x10, 0x85, 0xC9, 0x75, 0x0C, 0x39, 0x55, 0x0C, 0x75, 0x08, 0x33, 0xC0, 0xEB, 0x04,
        0x85, 0xD2, 0x74, 0x02, 0x8B, 0x42, 0x0C, 0x85, 0xC0, 0x74, 0x08, 0x85, 0xD2, 0x75, 0x04,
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
    assert_eq!(candidates[0].config.name, "CisLugI");
}
