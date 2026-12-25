use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_tssystem_exe() {
    let adapter = TsSystemAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["TSSystem.exe"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn scan_process_name_is_case_sensitive_and_uses_basename() {
    let adapter = TsSystemAdapter;
    let range = ScanRange::new(0x400000, [0x90], true).unwrap();
    let match_input = ScanEvidence::new(Architecture::X86, [range.clone()])
        .with_process_name(r"C:\sample\TSSystem-player.exe");
    assert_eq!(
        adapter.detect_with_scan(&match_input),
        Some(DetectionResult::Match)
    );

    let directory_only = ScanEvidence::new(Architecture::X86, [range.clone()])
        .with_process_name(r"C:\TSSystem\game.exe");
    assert_eq!(adapter.detect_with_scan(&directory_only), None);

    let wrong_case =
        ScanEvidence::new(Architecture::X86, [range]).with_process_name(r"C:\sample\tssystem.exe");
    assert_eq!(adapter.detect_with_scan(&wrong_case), None);
    let file = DetectionEvidence::new(Architecture::X86, ["TSSystem.exe"]);
    assert_eq!(adapter.detect(&file), DetectionResult::Match);
}

#[test]
fn discover_resolves_enclosing_function() {
    let adapter = TsSystemAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x10;
    let sig = [0xB9, 0x42, 0x00, 0x00, 0x00, 0xF3, 0xA5];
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
    assert_eq!(candidates[0].config.name, "TSSystem");
}
