use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_data_sdat() {
    let adapter = UtawarerumonoAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["Data/game.sdat"]
        )),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["game.exe"])),
        DetectionResult::NoMatch
    );
    assert!(!adapter.is_engine_certain());
}

#[test]
fn h_resolves_sig_to_reverse_funcstart() {
    let adapter = UtawarerumonoAdapter;
    let mut bytes = vec![0x90; 0x400];

    bytes[0x100..0x102].copy_from_slice(&[0x51, 0x53]);

    bytes[0x160..0x164].copy_from_slice(&[0x80, 0x10, 0x5c, 0x75]);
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
            assert!(param.flags.contains(HookType::CODEC_UTF8));
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn h2_hooks_every_match_at_plus_two_with_esi() {
    let adapter = UtawarerumonoAdapter;
    let mut bytes = vec![0x90; 0x1000];
    let sig = crate::discovery::BytePattern::must_parse(SIG_H2)
        .bytes()
        .to_vec();
    bytes[0x300..0x300 + sig.len()].copy_from_slice(&sig);
    bytes[0x500..0x500 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].address, 0x10000 + 0x300 + 2);
            assert_eq!(candidates[1].address, 0x10000 + 0x500 + 2);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -32);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_nomatch_without_signatures() {
    let adapter = UtawarerumonoAdapter;
    let bytes = vec![0x90; 0x100];
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}
