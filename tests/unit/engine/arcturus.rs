use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_three_advdata_files() {
    let adapter = ArcturusAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["advdata/voice.dat", "advdata/mes/x.mes", "advdata/se/y.pcm"],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["advdata/voice.dat"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_finds_h1_enclosing_function_and_h2_in_place() {
    let adapter = ArcturusAdapter;
    let mut bytes = vec![0x41; 0x400];
    let h1 = crate::discovery::BytePattern::must_parse(H1_SIG);

    for (i, b) in h1.bytes().iter().enumerate() {
        bytes[0x2e0 + i] = *b;
    }
    bytes[0x2c8..0x2d0].copy_from_slice(&[0xcc; 8]);
    let h2 = crate::discovery::BytePattern::must_parse(H2_SIG);
    for (i, b) in h2.bytes().iter().enumerate() {
        bytes[0x160 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].address, 0x102d0);
            assert_eq!(candidates[0].config.name, "Arcturus");
            assert_eq!(candidates[1].address, 0x10160);
            assert_eq!(candidates[1].config.name, "Arcturus2");
            let p0 = candidates[0].config.hook_param(0).unwrap();
            assert_eq!(p0.offset, 12);
            let p1 = candidates[1].config.hook_param(0).unwrap();
            assert_eq!(p1.offset, 8);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_is_no_match_without_either_strategy() {
    let adapter = ArcturusAdapter;
    let range = ScanRange::new(0x10000, vec![0x41; 0x200], true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}

#[test]
fn arcturus2_filter_strips_control_markup() {
    let hp = HookParam::default();

    let mut buf = FilterBuffer::from_bytes(b"\x81\x6fA\x81\x5eB\x81\x70@c1C@c\r\n\x81\x40X");
    arcturus2_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"BCX".to_vec());
}
