use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::HookParam;

#[test]
fn detect_matches_ages3rest_dll() {
    let adapter = Ages3ResTAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Ages3ResT.dll"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn first_strategy_hooks_full_string_utf16_stack3() {
    let adapter = Ages3ResTAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let head = [0x55, 0x8B, 0xEC];
    bytes[0x100..0x103].copy_from_slice(&head);
    let sig = [
        0x8D, 0x4F, 0x01, 0xFF, 0x15, 0x11, 0x22, 0x33, 0x44, 0x90, 0x8D, 0x8F, 0x11, 0x22, 0x33,
        0x44, 0xFF, 0x15, 0x11, 0x22, 0x33, 0x44, 0x8D, 0x11, 0x22, 0x33, 0x44, 0x66, 0x55, 0x8D,
        0x8F, 0x11, 0x22, 0x33, 0x44, 0xFF, 0x15, 0x11, 0x22, 0x33, 0x44, 0x8B, 0x11, 0xFF, 0x15,
        0x11, 0x22, 0x33, 0x44,
    ];
    bytes[0x108..0x108 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "Ages3ResT");
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::CODEC_UTF16)
    );

    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::FULL_STRING)
    );
    let hp: HookParam = candidates[0].config.hook_param(base + 0x100).unwrap();
    assert_eq!(hp.offset, 12);
}

#[test]
fn hook_1_requires_the_gate_inside_the_function_head_window() {
    let adapter = Ages3ResTAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x800];

    bytes[0x200..0x203].copy_from_slice(&[0x55, 0x8B, 0xEC]);

    let gate = crate::discovery::BytePattern::must_parse(SIG1_GATE)
        .bytes()
        .to_vec();
    bytes[0x210..0x210 + gate.len()].copy_from_slice(&gate);

    let sig2 = crate::discovery::BytePattern::must_parse(SIG2)
        .bytes()
        .to_vec();
    bytes[0x240..0x240 + sig2.len()].copy_from_slice(&sig2);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let DiscoveryResult::Found(candidates) = out else {
        panic!("expected Found");
    };
    let t2: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "Ages3ResT2")
        .collect();
    assert_eq!(t2.len(), 1);
    assert_eq!(t2[0].address, base + 0x200);
    let hp = t2[0].config.hook_param(t2[0].address).unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(!hp.flags.contains(HookType::FULL_STRING));
}

#[test]
fn hook_1_skips_matches_without_the_containment_gate() {
    let adapter = Ages3ResTAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x800];

    bytes[0x200..0x203].copy_from_slice(&[0x55, 0x8B, 0xEC]);
    let sig2 = crate::discovery::BytePattern::must_parse(SIG2)
        .bytes()
        .to_vec();
    bytes[0x240..0x240 + sig2.len()].copy_from_slice(&sig2);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert_eq!(out.candidates().len(), 0);
}
