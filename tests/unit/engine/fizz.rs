use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_gsp_files() {
    let adapter = FizzAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["data.gsp", "Image1.gsp", "bgm1.gsp", "se.gsp"],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["data.gsp"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_emits_variant_one() {
    let adapter = FizzAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];

    let entry = [0x8B, 0x4C, 0x24, 0x04];
    bytes[0x100..0x104].copy_from_slice(&entry);
    let sig2 = [
        0xBA, 0xFF, 0xFE, 0xFE, 0x7E, 0x03, 0xD0, 0x83, 0xF0, 0xFF, 0x33, 0xC2, 0x83, 0xC1, 0x04,
        0xA9, 0x00, 0x01, 0x01, 0x81, 0x74, 0x02,
    ];
    bytes[0x120..0x120 + sig2.len()].copy_from_slice(&sig2);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let gsd: Vec<_> = res
        .candidates()
        .iter()
        .filter(|c| c.config.name == "gsd")
        .collect();
    assert_eq!(gsd.len(), 1);
    assert_eq!(gsd[0].address, base + 0x100);
}
