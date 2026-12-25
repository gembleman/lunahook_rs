use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_footy2_dll() {
    let adapter = Footy2Adapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Footy2.dll"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_reverse_funcstart() {
    let adapter = Footy2Adapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let func_start = base + 0x100;
    bytes[func_start - base..func_start - base + FUNCSTART.len()].copy_from_slice(FUNCSTART);
    let sig = [
        0x3B, 0xD8, 0x72, 0x45, 0x83, 0xF9, 0x10, 0x72, 0x04, 0x8B, 0x16, 0xEB, 0x02,
    ];
    let sig_off = func_start - base + 0x40;
    bytes[sig_off..sig_off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, func_start);
    assert_eq!(candidates[0].config.name, "Footy2");
}
