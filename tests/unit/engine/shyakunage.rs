use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn fixture_range() -> ScanRange {
    let base = 0x0040_0000;
    let mut bytes = vec![0u8; 0x1000];
    bytes[0xfc..0x100].copy_from_slice(&[0xcc; 4]);
    bytes[0x108..0x110].copy_from_slice(&SIGNATURE);
    ScanRange::new(base, bytes, true).expect("fixture range is valid")
}

#[test]
fn detect_requires_image_dat() {
    let adapter = ShyakunageAdapter;
    let present = DetectionEvidence::new(Architecture::X86, ["image.dat"]);
    assert_eq!(adapter.detect(&present), DetectionResult::Match);
    let unrelated = DetectionEvidence::new(Architecture::X86, ["script.dat"]);
    assert_eq!(adapter.detect(&unrelated), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn discovery_resolves_signature_to_aligned_function_start() {
    let adapter = ShyakunageAdapter;
    let scan = ScanEvidence::new(Architecture::X86, [fixture_range()]);
    let candidates = adapter.discover(&scan).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x0040_0100);
    assert_eq!(candidates[0].config, adapter.config());
}

#[test]
fn discovery_is_no_match_when_signature_is_absent() {
    let adapter = ShyakunageAdapter;
    let mut bytes = vec![0u8; 0x1000];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc; 4]);
    let range = ScanRange::new(0x0040_0000, bytes, true).expect("range is valid");
    let scan = ScanEvidence::new(Architecture::X86, [range]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
}

#[test]
fn signature_outside_an_aligned_function_is_not_resolved() {
    let adapter = ShyakunageAdapter;
    let mut bytes = vec![0u8; 0x1000];

    bytes[0x108..0x110].copy_from_slice(&SIGNATURE);
    let range = ScanRange::new(0x0040_0000, bytes, true).expect("range is valid");
    let scan = ScanEvidence::new(Architecture::X86, [range]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
}

#[test]
fn non_executable_ranges_are_skipped() {
    let adapter = ShyakunageAdapter;
    let range = ScanRange::new(
        0x0040_0000,
        {
            let mut bytes = vec![0u8; 0x1000];
            bytes[0xfc..0x100].copy_from_slice(&[0xcc; 4]);
            bytes[0x108..0x110].copy_from_slice(&SIGNATURE);
            bytes
        },
        false,
    )
    .expect("range is valid");
    let scan = ScanEvidence::new(Architecture::X86, [range]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
}
