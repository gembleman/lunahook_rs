use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_data_script_pac() {
    let adapter = TerraLunarAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["data_script.pac"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["script.pac"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_combines_h2_and_h1() {
    let adapter = TerraLunarAdapter;
    let mut bytes = vec![0x41; 0x600];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let h2 = crate::discovery::BytePattern::must_parse(H2_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + h2.len()].copy_from_slice(&h2);

    let h1 = crate::discovery::BytePattern::must_parse(H1_SIG)
        .bytes()
        .to_vec();
    for base in [0x200usize, 0x210, 0x220] {
        bytes[base..base + h1.len()].copy_from_slice(&h1);
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].config.name, "AtelierD");
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates.len(), 4);
            assert!(
                candidates
                    .iter()
                    .all(|c| c.config.name == "AtelierD" || c.config.name == "TerraLunar")
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_strips_wait_marker() {
    let mut buf = FilterBuffer::from_bytes(b"x[w]y");
    terralunar_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"xy");
}
