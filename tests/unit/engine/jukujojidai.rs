use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_eight_files() {
    let adapter = JukujojidaiAdapter;
    let full = vec!["adv", "bg", "bgm", "ch", "ev", "se", "system", "voice"];
    let input = DetectionEvidence::new(Architecture::X86, full);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["adv", "bg"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function_wide_window() {
    let adapter = JukujojidaiAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x10;
    let sig = [
        0x41, 0x83, 0xC0, 0x20, 0x81, 0xF9, 0xC8, 0x00, 0x00, 0x00, 0x7C,
    ];
    let mut bytes = vec![0x41; 0x400];

    bytes[entry - base - 4..entry - base].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);

    let sig_off = entry - base + 0x200;
    bytes[sig_off..sig_off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, entry);
    assert_eq!(candidates[0].config.name, "jukujojidai");
}
