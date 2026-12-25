use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_fpk() {
    let adapter = VitaminSoftAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["a.fpk"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_short_circuits_textout_strategy_first() {
    let adapter = VitaminSoftAdapter;
    let base = 0x00400000usize;
    let textout = 0x7777_0000usize;
    let ext_text_out = 0x7777_0001usize;
    let (header_range, slots) = crate::engine::test_support::synthetic_iat_header_multi(
        base - 0x1000,
        &[textout, ext_text_out],
    );
    let textout_slot = slots[0];
    let mut bytes = vec![0x41; 0x2000];

    for (entry, call_off) in [(base + 0x10, 0x20usize), (base + 0x1010, 0x1020usize)] {
        bytes[entry - base - 4..entry - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
        let dispatch = [
            0xFF,
            0x15,
            (textout_slot & 0xff) as u8,
            ((textout_slot >> 8) & 0xff) as u8,
            ((textout_slot >> 16) & 0xff) as u8,
            ((textout_slot >> 24) & 0xff) as u8,
        ];
        bytes[call_off..call_off + 6].copy_from_slice(&dispatch);
    }
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = adapter.discover_with_exports(&input, Some(textout), Some(ext_text_out));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].config.name, "VitaminSoft");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
    assert!(
        candidates
            .iter()
            .all(|c| c.config.hook_type.contains(HookType::USING_STRING))
    );
}

#[test]
fn discover_falls_back_to_exttextout_when_textout_misses() {
    let adapter = VitaminSoftAdapter;
    let base = 0x00400000usize;
    let ext_text_out = 0x7777_0001usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, ext_text_out);
    let mut bytes = vec![0x41; 0x1000];
    let entry = base + 0x10;
    bytes[entry - base - 4..entry - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let dispatch = [
        0xFF,
        0x15,
        (slot & 0xff) as u8,
        ((slot >> 8) & 0xff) as u8,
        ((slot >> 16) & 0xff) as u8,
        ((slot >> 24) & 0xff) as u8,
    ];
    bytes[0x20..0x26].copy_from_slice(&dispatch);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = adapter.discover_with_exports(&input, None, Some(ext_text_out));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, entry);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3)))
    );
}
