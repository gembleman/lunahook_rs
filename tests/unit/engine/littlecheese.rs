use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_bmx() {
    let adapter = LittlecheeseAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["a.bmx"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["a.arc"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

fn fixture(prologue_marker: bool) -> ScanEvidence {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x200..0x202].copy_from_slice(&[0x83, 0xC4]);
    if prologue_marker {
        bytes[0x1FC..0x200].copy_from_slice(&(PROLOGUE_MARKER.to_le_bytes()));
    }
    let sig = [0x81, 0xFA, 0x40, 0x81, 0x00, 0x00, 0x75];
    bytes[0x280..0x287].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    ScanEvidence::new(Architecture::X86, vec![range])
}

#[test]
fn discover_selects_prologue_variant() {
    let adapter = LittlecheeseAdapter;
    let res = adapter.discover(&fixture(true));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00400000 + 0x1FC);
    assert_eq!(candidates[0].config.name, "littlecheese");
    assert!(candidates[0].config.split.is_none());
}

#[test]
fn discover_selects_split_variant_without_prologue_marker() {
    let adapter = LittlecheeseAdapter;
    let res = adapter.discover(&fixture(false));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00400000 + 0x200);
    assert_eq!(candidates[0].config.name, "littlecheese");
    assert!(candidates[0].config.split.is_some());
}
