use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_data_pak_glob() {
    let adapter = PaletteAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["data\\a.pak"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["data\\a.bin"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function() {
    let adapter = PaletteAdapter;

    assert_eq!(crate::discovery::BytePattern::must_parse(SIG).len(), 40);

    let mut bytes = vec![0x41; 0x400];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[0].config.name, "Palette");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
