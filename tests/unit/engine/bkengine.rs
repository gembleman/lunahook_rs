use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_matches_bkarc() {
    let ok = DetectionEvidence::new(Architecture::X86, vec!["game.bkarc"]);
    assert_eq!(BkEngineAdapter.detect(&ok), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(BkEngineAdapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn bkengine1_and_2_resolve_enclosing_functions() {
    let base = 0x00400000usize;
    let sig1 = [
        0x64, 0xa3, 0x00, 0x00, 0x00, 0x00, 0x8b, 0xf1, 0x8b, 0x45, 0x08, 0x0f, 0x57, 0xc0, 0xc7,
        0x06, 0x02, 0x00, 0x00, 0x00,
    ];
    let sig2 = [
        0xb8, 0xff, 0x00, 0x00, 0x00, 0x66, 0x3b, 0x06, 0x1b, 0xc0, 0xf7, 0xd8, 0x40,
    ];
    let mut bytes = vec![0x41; 0x400];
    bytes[0x100..0x100 + sig1.len()].copy_from_slice(&sig1);
    bytes[0x100 - 4..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    bytes[0x200..0x200 + sig2.len()].copy_from_slice(&sig2);
    bytes[0x1f0 - 4..0x1f0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = BkEngineAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    let c1 = candidates
        .iter()
        .find(|c| c.config.name == "BKEngine1")
        .unwrap();
    assert_eq!(c1.address, base + 0x100);
    let hp1 = c1.config.hook_param(c1.address).unwrap();
    assert_eq!(hp1.offset, 4);
    assert_eq!(hp1.index, 0);
    assert!(hp1.flags.contains(HookType::CODEC_UTF16));
    assert!(hp1.flags.contains(HookType::DATA_INDIRECT));
    let c2 = candidates
        .iter()
        .find(|c| c.config.name == "BKEngine2")
        .unwrap();
    assert_eq!(c2.address, base + 0x1f0);
    let hp2 = c2.config.hook_param(c2.address).unwrap();
    assert!(hp2.flags.contains(HookType::NO_CONTEXT));
}

#[test]
fn bkengine3_picks_the_most_referenced_function() {
    let base = 0x00400000usize;
    let sig = [0x6a, 0xff, 0x6a, 0x00, 0x56];
    let mut bytes = vec![0x41; 0x400];

    for off in [0x110usize, 0x130] {
        bytes[off..off + sig.len()].copy_from_slice(&sig);
    }
    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    bytes[0x240..0x240 + sig.len()].copy_from_slice(&sig);
    bytes[0x1fc..0x200].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = BkEngineAdapter.discover(&input);
    let c3 = res
        .candidates()
        .iter()
        .find(|c| c.config.name == "BKEngine3")
        .expect("BKEngine3 candidate");
    assert_eq!(c3.address, base + 0x100);
    let hp = c3.config.hook_param(c3.address).unwrap();
    assert_eq!(hp.offset, -16);
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::USING_STRING));
}
