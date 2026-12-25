use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_arc_nsa() {
    let ok = DetectionEvidence::new(Architecture::X86, vec!["arc.nsa"]);
    assert_eq!(OnscripterAdapter.detect(&ok), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(OnscripterAdapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn onscripter_hooks_eax_register_utf8() {
    let base = 0x00400000usize;
    let sig = [
        0x8b, 0xbe, 0x00, 0x10, 0x00, 0x00, 0x80, 0x3c, 0x07, 0x00, 0x8d, 0x1c, 0x07, 0x75, 0x01,
        0x8b, 0xce, 0xe8, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x20..0x20 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = OnscripterAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x20);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -8);
    assert!(hp.flags.contains(HookType::CODEC_UTF8));
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn onscripter_filter_strips_escapes_and_folds_underscores() {
    let mut buf = FilterBuffer::from_bytes(b"hello_world\\@foo/bar");
    onscripter_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"hello\nworldfoobar");

    let mut repeat = FilterBuffer::from_bytes(b"hello_world\\@foo/bar");
    onscripter_filter(&mut repeat, &HookParam::default());
    assert!(repeat.is_empty());
}
