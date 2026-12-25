use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_is_documented_no_match_for_the_resource_string_probe() {
    let adapter = AksysGamesAdapter;
    let input = DetectionEvidence::new(Architecture::X86, [] as [&str; 0]);
    assert_eq!(adapter.detect(&input), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_aligns_back_to_the_16_byte_prologue_and_hooks_it() {
    let adapter = AksysGamesAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG);
    let sig_off = 0x2e0;
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[sig_off + i] = *b;
    }

    bytes[0x2d0..0x2d3].copy_from_slice(&[0x55, 0x8b, 0xec]);

    bytes[0x2cc..0x2cf].copy_from_slice(&[0x55, 0x8b, 0xec]);

    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x102d0);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_rejects_when_no_aligned_prologue_is_found() {
    let adapter = AksysGamesAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG);
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[0x2e0 + i] = *b;
    }

    bytes[0x2cc..0x2cf].copy_from_slice(&[0x55, 0x8b, 0xec]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}
