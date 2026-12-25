use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_both_archive_files() {
    let adapter = TamaSoftLostchildAdapter;
    let full = DetectionEvidence::new(Architecture::X86, vec!["data.epk", "data.e01"]);
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["data.epk"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_matches_the_primary_ladder_in_place() {
    let adapter = TamaSoftLostchildAdapter;
    let base = 0x0040_0000usize;
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    let mut bytes = vec![0x90u8; 0x400];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "TamaSoft");
}

#[test]
fn discover_collects_both_signature_variants() {
    let adapter = TamaSoftLostchildAdapter;
    let base = 0x0040_0000usize;
    let primary = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    let secondary = crate::discovery::BytePattern::must_parse(SIG2)
        .bytes()
        .to_vec();
    let mut bytes = vec![0x90u8; 0x800];
    bytes[0x100..0x100 + primary.len()].copy_from_slice(&primary);
    bytes[0x400..0x400 + secondary.len()].copy_from_slice(&secondary);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let mut addresses: Vec<usize> = res.candidates().iter().map(|c| c.address).collect();
    addresses.sort_unstable();
    assert_eq!(addresses, vec![base + 0x100, base + 0x400]);
}

#[test]
fn discover_is_no_match_without_any_signature() {
    let adapter = TamaSoftLostchildAdapter;
    let range = ScanRange::new(0x0040_0000, vec![0x90u8; 0x400], true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}
