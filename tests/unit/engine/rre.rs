use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_rrecfg_rcf() {
    let adapter = RreAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["rrecfg.rcf"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

fn call_site_range(base: usize, is_dbcs: usize, marker: u16) -> ScanRange {
    let slot = base + 0x800;
    let mut bytes = vec![0x41; 0x1800];
    bytes[0x800..0x804].copy_from_slice(&(is_dbcs as u32).to_le_bytes());

    let call_off = 0x1200 - 6;
    bytes[call_off - 2..call_off].copy_from_slice(&marker.to_le_bytes());
    let dispatch = [
        0xFF,
        0x15,
        (slot & 0xff) as u8,
        ((slot >> 8) & 0xff) as u8,
        ((slot >> 16) & 0xff) as u8,
        ((slot >> 24) & 0xff) as u8,
    ];
    bytes[call_off..call_off + 6].copy_from_slice(&dispatch);
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn discover_selects_new_variant_on_51c3_marker() {
    let adapter = RreAdapter;
    let base = 0x00400000usize;
    let is_dbcs = 0x7777_0000usize;
    let range = call_site_range(base, is_dbcs, 0x51c3);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover_with_export(&input, Some(is_dbcs));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1200 - 6);
    assert_eq!(candidates[0].config.name, "RRE");
    assert!(candidates[0].config.text_fun.is_none());
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Eax)
    );
}

#[test]
fn discover_selects_old_variant_text_fun_without_marker() {
    let adapter = RreAdapter;
    let base = 0x00400000usize;
    let is_dbcs = 0x7777_0000usize;
    let range = call_site_range(base, is_dbcs, 0x1234);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover_with_export(&input, Some(is_dbcs));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1200 - 6);
    assert_eq!(candidates[0].config.name, "RRE");
    assert!(candidates[0].config.text_fun.is_some());
}
