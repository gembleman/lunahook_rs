use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_is_always_nomatch_for_resource_gate() {
    let adapter = SideBAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["any.exe"])),
        DetectionResult::NoMatch
    );
    assert!(adapter.is_engine_certain());
}

#[test]
fn discover_hooks_prologue_push_ebp_when_pattern_found() {
    let adapter = SideBAdapter;
    let mut bytes = vec![0x90; 0x200];

    bytes[0x180] = 0x55;
    let pattern = crate::discovery::BytePattern::must_parse(PATTERN);
    for (i, b) in pattern.bytes().iter().enumerate() {
        bytes[0x1a5 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);

            assert_eq!(candidates[0].address, 0x10180);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(param.flags.contains(HookType::USING_SPLIT));

            assert_eq!(param.split, 0);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_nomatch_when_prologue_is_not_push_ebp() {
    let adapter = SideBAdapter;
    let mut bytes = vec![0x90; 0x200];
    bytes[0x180] = 0xcc;
    let pattern = crate::discovery::BytePattern::must_parse(PATTERN);
    for (i, b) in pattern.bytes().iter().enumerate() {
        bytes[0x1a5 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}

#[test]
fn discover_nomatch_when_pattern_absent() {
    let adapter = SideBAdapter;
    let bytes = vec![0x90; 0x200];
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}

#[test]
fn discover_nomatch_when_walkback_escapes_range() {
    let adapter = SideBAdapter;
    let mut bytes = vec![0x90; 0x200];
    let pattern = crate::discovery::BytePattern::must_parse(PATTERN);
    for (i, b) in pattern.bytes().iter().enumerate() {
        bytes[i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}
