use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_comnarc_arc() {
    let adapter = Nexton1Adapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["comnArc.arc"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_strlen_prologue_on_stack_one() {
    let adapter = Nexton1Adapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let sig = [
        0x56, 0x8B, 0x74, 0x24, 0x08, 0x8B, 0xC6, 0x57, 0x8D, 0x78, 0x01, 0xEB, 0x03, 0x8D, 0x49,
        0x00, 0x8A, 0x10, 0x83, 0xC0, 0x01, 0x84, 0xD2, 0x75, 0xF7, 0x2B, 0xC7, 0x50, 0x56, 0x83,
        0xC1, 0x04,
    ];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "NEXTON1");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
}
