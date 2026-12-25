use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_mma_and_sfe_dll() {
    let adapter = TroyAdapter;
    let full = DetectionEvidence::new(Architecture::X86, vec!["a.mma", "sfe.dll"]);
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["sfe.dll"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function() {
    let adapter = TroyAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x10;
    let sig = [
        0x3C, 0x82, 0x11, 0x22, 0x80, 0xFB, 0x9F, 0x11, 0x22, 0x80, 0xFB, 0xF1,
    ];
    let mut bytes = vec![0x41; 0x80];
    bytes[entry - base - 4..entry - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let sig_off = entry - base + 0x10;
    bytes[sig_off..sig_off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, entry);
    assert_eq!(candidates[0].config.name, "Troy");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
    );
}
