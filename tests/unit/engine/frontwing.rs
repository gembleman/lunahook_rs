use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn frontwing2_detect_matches_when_all_archives_present() {
    let input = DetectionEvidence::new(
        Architecture::X86,
        [
            "MDT/00.dat",
            "BGM.dat",
            "CHIP.dat",
            "ef.dat",
            "Init.dat",
            "SE.dat",
        ],
    );
    assert_eq!(FrontWing2Adapter.detect(&input), DetectionResult::Match);
}

#[test]
fn frontwing_classic_discovers_via_enclosing_aligned_function() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    bytes[0x10c..0x110].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);

    let sig = [
        0x05, 0x00, 0x00, 0x00, 0x80, 0x15, 0x00, 0x00, 0x00, 0x80, 0xd1, 0xf8, 0x85, 0xc0,
    ];
    bytes[0x140..0x140 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = FrontWingAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x110);
}

#[test]
fn frontwing_classic_falls_back_to_find_funcstart() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    bytes[0x123..0x126].copy_from_slice(&[0x55, 0x8b, 0xec]);

    let sig = [
        0x05, 0x00, 0x00, 0x00, 0x80, 0x15, 0x00, 0x00, 0x00, 0x80, 0xd1, 0xf8, 0x85, 0xc0,
    ];
    bytes[0x180..0x180 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = FrontWingAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x123);
}

#[test]
fn frontwing2_discovers_via_strategy_2_when_strategy_1_misses() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x2000];

    bytes[0x1fc..0x200].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);

    let sig2_bytes = [
        0x8b, 0x55, 0xf8, 0x03, 0x55, 0x10, 0x03, 0x55, 0x04, 0x8b, 0x45, 0x0c, 0x0f, 0xbe, 0x0c,
        0x10, 0x83, 0xf9, 0x0d, 0x75, 0x02, 0x8b, 0x55, 0xf8, 0x03, 0x55, 0x10, 0x03, 0x55, 0x04,
        0x8b, 0x45, 0x0c, 0x0f, 0xbe, 0x4c, 0x10, 0x01, 0x83, 0xf9, 0x0a, 0x75, 0x02, 0x8b, 0x55,
        0xf8, 0x03, 0x55, 0x10, 0x03, 0x55, 0x04, 0x8b, 0x45, 0x0c, 0x0f, 0xbe, 0x4c, 0x10, 0x02,
        0x83, 0xf9, 0x0d, 0x75, 0x02, 0x8b, 0x55, 0xf8, 0x03, 0x55, 0x10, 0x03, 0x55, 0x04, 0x8b,
        0x45, 0x0c, 0x0f, 0xbe, 0x4c, 0x10, 0x03, 0x83, 0xf9, 0x0a, 0x74, 0x01,
    ];
    bytes[0x250..0x250 + sig2_bytes.len()].copy_from_slice(&sig2_bytes);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = FrontWing2Adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
}

#[test]
fn frontwing2_filter1_strips_ruby_comma_and_paths() {
    let text = b"test line \r\nimg\\bg\\cg01\r\n[rb,A,B],C,D\n";
    let mut buf = FilterBuffer::from_bytes(text);
    let dummy_hp = HookParam::default();
    frontwing2_filter1(&mut buf, &dummy_hp);

    assert_eq!(buf.as_bytes(), b"test line ACD");
}

#[test]
fn frontwing2_filter2_deduplicates() {
    let mut buf1 = FilterBuffer::from_bytes(b"duplicate text");
    let dummy_hp = HookParam::default();
    frontwing2_filter2(&mut buf1, &dummy_hp);
    assert_eq!(buf1.as_bytes(), b"duplicate text");

    let mut buf2 = FilterBuffer::from_bytes(b"duplicate text");
    frontwing2_filter2(&mut buf2, &dummy_hp);
    assert!(buf2.is_empty());
}
