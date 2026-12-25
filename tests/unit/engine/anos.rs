use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_three_targets() {
    let adapter = AnosAdapter;
    let full = vec!["anos.dat", "MOVIE/op.AVI", "MP3/bgm.MP3"];
    let input = DetectionEvidence::new(Architecture::X86, full);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["anos.dat"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function_narrow_window() {
    let adapter = AnosAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x10;
    let sig = [
        0x8A, 0x01, 0x33, 0xF6, 0x3C, 0x81, 0x57, 0x89, 0x74, 0x24, 0x10, 0x89, 0x74, 0x24, 0x20,
        0x72, 0x10, 0x3C, 0x83, 0x77, 0x10, 0x25, 0xFF, 0x00, 0x00, 0x00, 0x33, 0xD2, 0x8A, 0x51,
        0x01,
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
    assert_eq!(candidates[0].config.name, "ANOS");
}
