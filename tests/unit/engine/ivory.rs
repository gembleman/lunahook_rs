use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_sg_and_px_file_all() {
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "BG/bg1.sg",
            "CHR/chr.sg",
            "MAP/map.sg",
            "PARTS/pt.sg",
            "MUSIC/bgm.px",
            "SE/se.px",
        ],
    );
    assert_eq!(IvoryAdapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["BG/bg1.sg"]);
    assert_eq!(IvoryAdapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn ivory_hooks_stack_slot_one_with_quote_filter() {
    let base = 0x00400000usize;
    let sig = [
        0x56, 0x8b, 0x74, 0x24, 0x08, 0x57, 0x8b, 0xf9, 0x8a, 0x06, 0x84, 0xc0, 0x74, 0x01, 0xa8,
        0x80, 0x74, 0x0f, 0x6a, 0x02, 0x56, 0x8b, 0xcf, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x83, 0xc6,
        0x02,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x30..0x30 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = IvoryAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x30);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn th3_filter_collapses_the_quote_pair() {
    let mut buf = FilterBuffer::from_bytes(b"\x81\x75\x81\x76");
    th3_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"\x81\x75");
    let mut other = FilterBuffer::from_bytes(b"\x81\x75 text");
    th3_filter(&mut other, &HookParam::default());
    assert_eq!(other.as_bytes(), b"\x81\x75 text");
}
