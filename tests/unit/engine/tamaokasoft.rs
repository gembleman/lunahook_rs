use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_all_nine_acv() {
    let adapter = TamaokaSoftAdapter;
    let files = [
        "ac.acv",
        "bg.acv",
        "char.acv",
        "ed.acv",
        "info.acv",
        "op.acv",
        "se.acv",
        "snr.acv",
        "voice.acv",
    ];
    let input = DetectionEvidence::new(Architecture::X86, files);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, files[..8].iter().copied());
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn export_is_the_hook_address() {
    let adapter = TamaokaSoftAdapter;
    let scan = ScanEvidence::new(Architecture::X86, vec![]);
    let out = adapter.discover_with_export(&scan, Some(0x7f00_5566));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x7f00_5566);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 16);
            assert_eq!(param.split, 16);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::USING_SPLIT));
        }
        other => panic!("expected Found, got {other:?}"),
    }
    assert_eq!(
        adapter.discover_with_export(&scan, None),
        DiscoveryResult::NoMatch
    );
}
