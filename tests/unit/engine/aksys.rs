use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_system_bra() {
    let gxp = DetectionEvidence::new(Architecture::X86, vec!["System.bra"]);
    assert_eq!(AksysAdapter.detect(&gxp), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(AksysAdapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn aksys_resolves_function_start_with_register_edx_text_and_split() {
    let base = 0x00400000usize;
    let mut sig = vec![
        0x68, 0xe9, 0xfd, 0x00, 0x00, 0x56, 0x68, 0xa4, 0x03, 0x00, 0x00,
    ];
    sig.extend_from_slice(&[0x33, 0xc0, 0x33, 0xd2, 0xe8, 0x00, 0x00, 0x00, 0x00]);
    let mut bytes = vec![0x90; 0x200];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);

    bytes[0x40] = 0x55;
    bytes[0x41] = 0x8b;
    bytes[0x42] = 0xec;
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = AksysAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x40);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -16);
    assert_eq!(hp.split, -16);
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::USING_SPLIT));
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn aksys_filter_removes_line_tags() {
    let mut buf = FilterBuffer::from_bytes(b"@1rhello@-1r world");
    aksys_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"hello world");
}
