use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_sinario_spt() {
    let adapter = StrongerAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["data/sinario/1.spt"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_unique_xref_chain() {
    let adapter = StrongerAdapter;
    let base = 0x00400000usize;
    let glyph = 0x7777_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let mut bytes = vec![0x41; 0x2000];

    let disp_entry = base + 0x1010;
    let hook_entry = base + 0x1380;
    bytes[disp_entry - base - 4..disp_entry - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    bytes[hook_entry - base - 4..hook_entry - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let mov_off = 0x1200usize;
    let mov = [
        0x8B,
        0x3D,
        (slot & 0xff) as u8,
        ((slot >> 8) & 0xff) as u8,
        ((slot >> 16) & 0xff) as u8,
        ((slot >> 24) & 0xff) as u8,
    ];
    bytes[mov_off..mov_off + 6].copy_from_slice(&mov);

    let xref = base + 0x1400;
    bytes[xref - base] = 0xe8;
    let rel = disp_entry.wrapping_sub(xref + 5) as u32;
    bytes[xref - base + 1..xref - base + 5].copy_from_slice(&rel.to_le_bytes());
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = adapter.discover_with_export(&input, Some(glyph));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, hook_entry);
    assert_eq!(candidates[0].config.name, "Stronger");
}
