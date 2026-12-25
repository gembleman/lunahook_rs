use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_dat_arc() {
    let adapter = FocasLensAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["dat/script.arc"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_offsets_into_byte_copy() {
    let adapter = FocasLensAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let sig = [0x8A, 0x14, 0x02, 0x88, 0x14, 0x06, 0x40, 0x3B, 0xC3];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x103);
    assert_eq!(candidates[0].config.name, "FocasLens");
    assert!(candidates[0].config.text_fun.is_some());
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::FIXING_SPLIT)
    );
}
