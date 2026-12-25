use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_three_extensions() {
    let adapter = RufAdapter;
    let full = DetectionEvidence::new(Architecture::X86, vec!["a.arc", "b.wsm", "c.scb"]);
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["a.arc"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);

    let bmx = DetectionEvidence::new(Architecture::X86, vec!["a.arc", "b.scb", "c.wsm", "d.bmx"]);
    assert_eq!(adapter.detect(&bmx), DetectionResult::Match);
}

#[test]
fn discover_resolves_funcstart_via_primary_signature() {
    let adapter = RufAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x300;
    let mut bytes = vec![0x41; 0x400];
    bytes[entry - base..entry - base + 3].copy_from_slice(&[0x55, 0x8b, 0xec]);
    let sig = [
        0x81, 0xFE, 0x00, 0x01, 0x00, 0x00, 0x8B, 0xF0, 0x76, 0x07, 0x81, 0x6D, 0xF4, 0x00, 0x80,
        0x00, 0x00,
    ];
    let sig_off = entry - base + 0x40;
    bytes[sig_off..sig_off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, entry);
    assert_eq!(candidates[0].config.name, "Ruf");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Edx)
    );
}

#[test]
fn discover_falls_back_to_secondary_signature() {
    let adapter = RufAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x300;
    let mut bytes = vec![0x41; 0x400];
    bytes[entry - base..entry - base + 3].copy_from_slice(&[0x55, 0x8b, 0xec]);
    let sig = [
        0x81, 0xFE, 0x00, 0x01, 0x00, 0x00, 0x76, 0x07, 0x81, 0x6D, 0xF4, 0x00, 0x80, 0x00, 0x00,
    ];
    let sig_off = entry - base + 0x40;
    bytes[sig_off..sig_off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, entry);
}
