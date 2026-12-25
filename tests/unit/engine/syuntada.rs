use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_dsch_dat() {
    let adapter = SyuntadaAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["dSch.dat"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["dSc.dat"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn hook1_offsets_match_plus_0xf_regoffset_ebp() {
    let adapter = SyuntadaAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(HOOK1_SIG)
        .bytes()
        .to_vec();
    bytes[0x120..0x120 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x120 + 0xf);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -28);
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
            assert_eq!(candidates[0].config.name, "Syuntada");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn hook2_falls_through_to_enclosing_stack3() {
    let adapter = SyuntadaAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(HOOK2_SIG)
        .bytes()
        .to_vec();
    bytes[0x130..0x130 + sig.len()].copy_from_slice(&sig);

    bytes[0x11c..0x120].fill(0xcc);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x120);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 12);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
