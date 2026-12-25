use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_nayuta_file_set() {
    let adapter = PinkQuestionAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["nayuta.exe", "data.000"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["nayuta.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_requires_exactly_one_e8_xref_and_resolves_caller() {
    let adapter = PinkQuestionAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);

    bytes[0x1ec..0x1f0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);

    let rel = (0x100u32.wrapping_sub(0x205)) as i32;
    bytes[0x200] = 0xe8;
    bytes[0x201..0x205].copy_from_slice(&rel.to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x1f0);
            assert_eq!(candidates[0].config.name, "PinkQuestion");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_rejects_multiple_xrefs() {
    let adapter = PinkQuestionAdapter;
    let mut bytes = vec![0x41; 0x600];
    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);

    for caller_start in [0x200usize, 0x300] {
        bytes[caller_start] = 0xe8;
        let rel = (0x100u32.wrapping_sub((caller_start + 5) as u32)) as i32;
        bytes[caller_start + 1..caller_start + 5].copy_from_slice(&rel.to_le_bytes());
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert_eq!(out, DiscoveryResult::NoMatch);
}
