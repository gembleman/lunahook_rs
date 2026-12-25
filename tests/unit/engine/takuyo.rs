use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_full_archive_set() {
    let adapter = TakuyoAdapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "voicedata1.arc",
            "voicedata1.bin",
            "sedata.arc",
            "sedata.bin",
            "BGMDATA.ARC",
            "BGMDATA.BIN",
            "bmpdata.arc",
            "bmpdata.bin",
            "sysdata.arc",
            "sysdata.bin",
            "scrdata.arc",
            "scrdata.bin",
        ],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["sedata.arc"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function_with_split() {
    let adapter = TakuyoAdapter;
    let mut bytes = vec![0x41; 0x800];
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
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::USING_SPLIT));
            assert_eq!(param.split, 4);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
