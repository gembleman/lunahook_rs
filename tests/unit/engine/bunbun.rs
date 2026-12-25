use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_pac_bin() {
    let adapter = BunBunAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["pac/a.bin"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let wrong_dir = DetectionEvidence::new(Architecture::X86, vec!["a.bin"]);
    assert_eq!(adapter.detect(&wrong_dir), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn discover_hooks_the_match_in_place_with_ansi_be_single_char() {
    let adapter = BunBunAdapter;
    let mut bytes = vec![0x41; 0x200];
    let sig = crate::discovery::BytePattern::must_parse(SIG);
    let sig_off = 0x100;
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[sig_off + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10100);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::USING_CHAR));
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
