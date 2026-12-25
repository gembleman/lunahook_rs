use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn signature_bytes() -> Vec<u8> {
    SIGNATURE.to_vec()
}

#[test]
fn signature_is_exact_and_near_miss_is_rejected() {
    let adapter = TypemoonAdapter::new();
    let pattern = adapter.signature();
    let mut padded = vec![0x90];
    padded.extend(signature_bytes());
    padded.push(0x90);
    assert_eq!(pattern.scan(&padded), vec![1]);
    let mut near_miss = padded.clone();
    near_miss[6] = 0x42;
    assert!(pattern.scan(&near_miss).is_empty());
}

#[test]
fn detect_requires_data_hfa_file_evidence_at_the_game_root() {
    let adapter = TypemoonAdapter::new();
    let evidence = DetectionEvidence::new(Architecture::X64, ["data1.hfa"]);
    assert!(adapter.detected(&evidence));
    let cased = DetectionEvidence::new(Architecture::X64, ["DATA99.HFA"]);
    assert!(adapter.detected(&cased));

    let no_evidence = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert!(!adapter.detected(&no_evidence));

    let unrelated_files = DetectionEvidence::new(Architecture::X64, ["base/game.dat"]);
    assert!(!adapter.detected(&unrelated_files));

    let nested = DetectionEvidence::new(Architecture::X64, ["sub/data1.hfa"]);
    assert!(!adapter.detected(&nested));
}

fn range_with_enclosing_function(base: usize) -> ScanRange {
    let mut bytes = vec![0x41; 0x40];

    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    bytes[0x14..0x14 + SIGNATURE.len()].copy_from_slice(&SIGNATURE);
    ScanRange::new(base, bytes, true).unwrap()
}

#[test]
fn discovery_returns_the_enclosing_function_address() {
    let adapter = TypemoonAdapter::new();
    let range = range_with_enclosing_function(0x20000);
    let data = ScanEvidence::new(Architecture::X64, [range]);
    let result = adapter.discover(&data);
    let candidates = result.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x20010);
    assert_eq!(candidates[0].config, adapter.config());
}

#[test]
fn discovery_emits_only_the_first_match_across_ranges() {
    let adapter = TypemoonAdapter::new();
    let first = range_with_enclosing_function(0x20000);
    let second = range_with_enclosing_function(0x30000);
    let data = ScanEvidence::new(Architecture::X64, [first, second]);
    let candidates = adapter.discover(&data).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x20010);
}

#[test]
fn discovery_ignores_non_executable_ranges() {
    let adapter = TypemoonAdapter::new();
    let mut range = range_with_enclosing_function(0x30000);
    range.executable = false;
    let data = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(adapter.discover(&data), DiscoveryResult::NoMatch);
}

#[test]
fn discovery_skips_matches_with_no_resolvable_enclosing_function() {
    let adapter = TypemoonAdapter::new();
    let mut bytes = vec![0x41; MAX_FUNCTION_SIZE + 0x40];
    let offset = MAX_FUNCTION_SIZE;
    bytes[offset..offset + SIGNATURE.len()].copy_from_slice(&SIGNATURE);
    let range = ScanRange::new(0x40000, bytes, true).unwrap();
    let data = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(adapter.discover(&data), DiscoveryResult::NoMatch);
}
