use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_matches_eagls_dll() {
    let adapter = EaglsAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["EAGLS.dll"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["eagls2.dll"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn export_is_the_hook_address() {
    let adapter = EaglsAdapter;
    let scan = ScanEvidence::new(Architecture::X86, vec![]);
    let out = adapter.discover_with_export(&scan, Some(0x77aa_1122));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x77aa_1122);
            assert_eq!(candidates[0].config.name, "EAGLS");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
            assert!(param.flags.contains(HookType::USING_SPLIT));
            assert_eq!(param.split, 16);
        }
        other => panic!("expected Found, got {other:?}"),
    }
    assert_eq!(
        adapter.discover_with_export(&scan, None),
        DiscoveryResult::NoMatch
    );
}
