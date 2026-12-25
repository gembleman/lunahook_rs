use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_data_file_set() {
    let adapter = RpgMakerAdapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "data/game.dat",
            "data/psl.dat",
            "data/scenario.dat",
            "data/system.dat",
        ],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["data/game.dat"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function() {
    let adapter = RpgMakerAdapter;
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
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[0].config.name, "RPGMaker");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_drops_all_ascii_and_collapses_color_markers() {
    let mut ascii = FilterBuffer::from_bytes(b"hello");
    rpgmaker_filter(&mut ascii, &HookParam::default());
    assert!(ascii.as_bytes().is_empty());

    let mut marked = FilterBuffer::from_bytes(&[
        0x82, 0xa0, b'@', b'c', b'[', b']', b'b', b'@', b'c', b'[', b']', b'c',
    ]);
    rpgmaker_filter(&mut marked, &HookParam::default());
    assert_eq!(marked.as_bytes(), &[0x82, 0xa0, b'b', b'c']);
}
