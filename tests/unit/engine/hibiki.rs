use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_arc_dat() {
    let adapter = HibikiAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["arc/msg.dat"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_emits_extra_and_yane() {
    let adapter = HibikiAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x500];

    for b in &mut bytes[0x0f0..0x100] {
        *b = 0x90;
    }
    let extra = [
        0x83, 0xFF, 0x20, 0x0F, 0x84, 0x11, 0x22, 0x33, 0x44, 0x81, 0xFF, 0x00, 0x30, 0x00, 0x00,
        0x0F, 0x84, 0x11, 0x22, 0x33, 0x44,
    ];
    bytes[0x1A0..0x1A0 + extra.len()].copy_from_slice(&extra);
    let yane = [
        0x83, 0xF9, 0x08, 0x8D, 0x45, 0x0C, 0x8D, 0x4D, 0xBC, 0x0F, 0x43, 0xC2, 0x0F, 0xB7, 0x04,
        0x70,
    ];
    bytes[0x300..0x300 + yane.len()].copy_from_slice(&yane);

    for b in &mut bytes[0x0f0..0x100] {
        *b = 0x90;
    }
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let names: Vec<&str> = res.candidates().iter().map(|c| c.config.name).collect();
    assert!(names.contains(&"hibiki_extra"));
    assert!(names.contains(&"YaneSDK"));
    assert!(
        res.candidates()
            .iter()
            .any(|c| c.config.name == "hibiki_extra" && c.address == base + 0x100)
    );
    assert!(
        res.candidates()
            .iter()
            .any(|c| c.config.name == "YaneSDK" && c.config.filter.is_some())
    );
}
