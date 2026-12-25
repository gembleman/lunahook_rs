use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_saisys_exe() {
    let adapter = MarineHeartAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["SaiSys.exe"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn scan_process_name_is_case_sensitive_and_uses_basename() {
    let adapter = MarineHeartAdapter;
    let range = ScanRange::new(0x400000, [0x90], true).unwrap();
    let match_input = ScanEvidence::new(Architecture::X86, [range.clone()])
        .with_process_name(r"C:\sample\SAISYS-player.exe");
    assert_eq!(
        adapter.detect_with_scan(&match_input),
        Some(DetectionResult::Match)
    );

    let directory_only = ScanEvidence::new(Architecture::X86, [range.clone()])
        .with_process_name(r"C:\SAISYS\game.exe");
    assert_eq!(adapter.detect_with_scan(&directory_only), None);

    let wrong_case =
        ScanEvidence::new(Architecture::X86, [range]).with_process_name(r"C:\sample\saisys.exe");
    assert_eq!(adapter.detect_with_scan(&wrong_case), None);
    let file = DetectionEvidence::new(Architecture::X86, ["SaiSys.exe"]);
    assert_eq!(adapter.detect(&file), DetectionResult::Match);
}

#[test]
fn discover_backs_off_to_push_ebp_head() {
    let adapter = MarineHeartAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x100] = 0x55;

    let sig = [
        0x51, 0x6A, 0x01, 0x6A, 0x03, 0x6A, 0x00, 0x6A, 0x00, 0x68, 0x80, 0x00, 0x00, 0x00, 0x6A,
        0x00, 0x6A, 0x00, 0x6A, 0x00, 0x68, 0x90, 0x01, 0x00, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0x6A,
        0x00, 0x8B, 0x46, 0x04, 0x50, 0xE8,
    ];
    bytes[0x166..0x166 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "MarineHeart");
    assert_eq!(
        candidates[0].config.extraction.indirect,
        Indirection::Indirect { index: 0 }
    );
}
