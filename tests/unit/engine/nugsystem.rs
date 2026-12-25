use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_seven_nug_dat_files() {
    let adapter = NUGSystemAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "bgm.dat",
            "data.dat",
            "image.dat",
            "se.dat",
            "story.dat",
            "system.dat",
            "voice.dat",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "bgm.dat",
            "data.dat",
            "image.dat",
            "se.dat",
            "story.dat",
            "system.dat",
        ],
    );
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn discover_hooks_first_match_in_place() {
    let adapter = NUGSystemAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG);
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[0x100 + i] = *b;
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

#[test]
fn discover_nomatch_without_signature() {
    let adapter = NUGSystemAdapter;
    let bytes = vec![0x41; 0x100];
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}
