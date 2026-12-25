use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_app_info_rson() {
    let adapter = TriangleMAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["fsroot_3/common/app_info.rson"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_m1_follows_utf16_string_via_push_to_enclosing() {
    let adapter = TriangleMAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x600];

    bytes[0x400..0x400 + STRING_FIRST_NAME.len()].copy_from_slice(STRING_FIRST_NAME);

    let string_addr = (base + 0x400) as u32;
    bytes[0x200] = 0x68;
    bytes[0x201..0x205].copy_from_slice(&string_addr.to_le_bytes());

    for b in &mut bytes[0x0f0..0x100] {
        *b = 0xcc;
    }
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "TriangleM");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
    );
}

#[test]
fn discover_m2_hooks_signature_on_ebx() {
    let adapter = TriangleMAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x300..0x306].copy_from_slice(&[0x33, 0xFF, 0x66, 0x39, 0x3B, 0x74]);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x300);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Ebx)
    );
}
