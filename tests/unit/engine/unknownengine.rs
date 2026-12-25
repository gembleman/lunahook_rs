use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_aqa() {
    let adapter = UnknownEngineAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["game.aqa"])),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["game.exe"])),
        DetectionResult::NoMatch
    );
    assert_wrong_arch(
        adapter.detect(&DetectionEvidence::new(Architecture::X64, vec!["game.aqa"])),
        Architecture::X86,
        Architecture::X64,
    );
}

#[test]
fn hooks_every_signature_match_with_data_indirect() {
    let adapter = UnknownEngineAdapter;
    let mut bytes = vec![0x90; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[1].address, 0x10000 + 0x200);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert_eq!(param.index, 0);
            assert!(param.flags.contains(HookType::DATA_INDIRECT));
            assert!(!param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
