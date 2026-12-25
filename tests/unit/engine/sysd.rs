use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_dpk_and_ini() {
    let adapter = SysdAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["game.dpk", "SYSD.INI"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["game.dpk"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_the_match_with_padding_and_split() {
    let adapter = SysdAdapter;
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
            assert_eq!(candidates[0].config.name, "Sysd");

            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.padding, 0x12);
            assert!(param.flags.contains(HookType::USING_SPLIT));
            assert_eq!(param.split, 8);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_strips_newlines() {
    let mut buf = FilterBuffer::from_bytes(b"a\nb\n");
    sysd_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"ab");
}
