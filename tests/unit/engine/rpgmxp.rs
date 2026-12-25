use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_matches_rgssad_glob() {
    let adapter = RpgmXpAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["data.rgssad"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["data.rgss3a"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn export_is_the_hook_address() {
    let adapter = RpgmXpAdapter;
    let scan = ScanEvidence::new(Architecture::X86, vec![]);
    let out = adapter.discover_with_export(&scan, Some(0x7f00_5566));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x7f00_5566);
            assert_eq!(candidates[0].config.name, "RpgmXP");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::CODEC_UTF16));
            assert!(param.flags.contains(HookType::USING_SPLIT));
            assert!(param.flags.contains(HookType::MODULE_OFFSET));
        }
        other => panic!("expected Found, got {other:?}"),
    }
    assert_eq!(
        adapter.discover_with_export(&scan, None),
        DiscoveryResult::NoMatch
    );
}
