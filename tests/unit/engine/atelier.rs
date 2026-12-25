use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_atelier_matches_message_dat() {
    let input = DetectionEvidence::new(Architecture::X86, ["message.dat"]);
    assert_eq!(AtelierAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_atelier2_matches_arc_and_ari() {
    let input = DetectionEvidence::new(Architecture::X86, ["game.arc", "game.ari"]);
    assert_eq!(Atelier2Adapter.detect(&input), DetectionResult::Match);

    let input_sub = DetectionEvidence::new(Architecture::X86, ["arc/data.arc", "arc/data.ari"]);
    assert_eq!(Atelier2Adapter.detect(&input_sub), DetectionResult::Match);
}

#[test]
fn discover_atelier_matches_kaguya2() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    let sig = [
        0x51, 0x50, 0xe8, 0x00, 0x11, 0x22, 0x33, 0x83, 0xc4, 0x08, 0x85, 0xc0, 0x78, 0xa1,
    ];
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = AtelierAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Eax.reg_offset());
    assert_eq!(
        hp.flags,
        HookType::USING_STRING
            | HookType::EMBED_AFTER_OVERWRITE
            | HookType::EMBED_ABLE
            | HookType::EMBED_DYNA_SJIS
    );
}

#[test]
fn discover_atelier2_matches_sig2() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    let sig = [0x83, 0xfe, 0x34, 0xf6, 0x11, 0x88, 0x22, 0x24, 0x29, 0x7d];
    bytes[0x300..0x300 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Atelier2Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x309);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 40);
    assert_eq!(hp.flags, HookType::USING_CHAR | HookType::NO_CONTEXT);
}
