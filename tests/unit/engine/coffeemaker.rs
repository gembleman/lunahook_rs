use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_epk_set() {
    let adapter = CoffeeMakerAdapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec!["VIC.EPK", "MUS.EPK", "SE.EPK", "CG.EPK", "SCR.EPK"],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["SCR.EPK"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_the_match() {
    let adapter = CoffeeMakerAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[0].config.name, "CoffeeMaker");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_removes_literal_backslash_w_triple() {
    let mut buf = FilterBuffer::from_bytes(b"a\\w\\w\\wb");
    coffeemaker_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"ab");
}
