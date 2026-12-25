use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_data_afs_glob() {
    let adapter = RegistaAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["data\\x.afs"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["data\\x.pak"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn sjs_signature_resolves_boundary_without_header() {
    let adapter = RegistaAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x110..0x114].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig = crate::discovery::BytePattern::must_parse(SJIS_SIG)
        .bytes()
        .to_vec();
    bytes[0x140..0x140 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].config.name, "Regista2");

            assert_eq!(candidates[0].address, 0x10000 + 0x110);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn old_signature_resolves_funcstart() {
    let adapter = RegistaAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x100..0x103].copy_from_slice(&[0x55, 0x8b, 0xec]);
    let sig = crate::discovery::BytePattern::must_parse(OLD_SIG)
        .bytes()
        .to_vec();
    bytes[0x120..0x120 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[0].config.name, "Regista");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
