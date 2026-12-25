use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_a98sys_pak() {
    let adapter = A98SysAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["A98SYS.PAK"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_requires_exactly_two_iat_sites() {
    let adapter = A98SysAdapter;
    let base = 0x00400000usize;
    let ext_text_out = 0x7777_0000usize;
    let (header_range, ext_text_out_slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, ext_text_out);
    let mut bytes = vec![0x41; 0x4000];
    let dispatch = [
        0xFF,
        0x15,
        (ext_text_out_slot & 0xff) as u8,
        ((ext_text_out_slot >> 8) & 0xff) as u8,
        ((ext_text_out_slot >> 16) & 0xff) as u8,
        ((ext_text_out_slot >> 24) & 0xff) as u8,
    ];

    let entry0 = base + 0x10;
    let entry1 = base + 0x1010;
    bytes[entry0 - base - 4..entry0 - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    bytes[entry1 - base - 4..entry1 - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let call0 = entry0 - base + 0x10;
    let call1 = entry1 - base + 0x10;
    bytes[call0..call0 + 6].copy_from_slice(&dispatch);
    bytes[call1..call1 + 6].copy_from_slice(&dispatch);

    let xref = base + 0x1200;
    let hook_entry = base + 0x1200 - 0x80;
    bytes[hook_entry - base - 4..hook_entry - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);

    let target = entry1;
    let rel = target.wrapping_sub(xref + 5) as u32;
    bytes[xref - base] = 0xe8;
    bytes[xref - base + 1..xref - base + 5].copy_from_slice(&rel.to_le_bytes());
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = adapter.discover_with_export(&input, Some(ext_text_out));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, hook_entry);
    assert_eq!(candidates[0].config.name, "A98SYS");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
}
