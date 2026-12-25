use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_pic_tp_archives() {
    let adapter = UnisonShift2Adapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec!["PIC.001", "TP.001", "GR.001", "BGM.001"],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["PIC.001"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn insert_2_resolves_prologue() {
    let adapter = UnisonShift2Adapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x100..0x103].copy_from_slice(&[0x83, 0xec, 0x08]);
    bytes[0x120..0x123].copy_from_slice(&[0x80, 0xfb, 0xa0]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert!(
                candidates
                    .iter()
                    .any(|c| c.config.name == "UnisonShift2" && c.address == 0x10000 + 0x100)
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn h1_offsets_past_signature() {
    let adapter = UnisonShift2Adapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(COPY_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert!(
                candidates
                    .iter()
                    .any(|c| c.config.name == "UnisonShift4" && c.address == 0x10000 + 0x100 + 19)
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn hash_filter_removes_marks() {
    let mut buf = FilterBuffer::from_bytes(b"a#b#c");
    hash_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"abc");
}
