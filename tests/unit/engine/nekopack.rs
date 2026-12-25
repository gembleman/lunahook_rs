use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_dat_glob() {
    let adapter = NekopackAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["script.dat"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_function_head() {
    let adapter = NekopackAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0x55, 0x8B, 0xEC, 0x81, 0xC4, 0xC4, 0xFD, 0xFF, 0xFF, 0xB8, 0xA8, 0xFF, 0x79, 0x00, 0x53,
        0x56, 0x57, 0x8B, 0x5D, 0x08,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00400000 + off);
    assert_eq!(candidates[0].config.name, "NekoPack");
}

#[test]
fn lovemilf_hooks_the_raw_match_on_stack3() {
    let adapter = NekopackAdapter;
    let mut code = vec![0x90; 0x10];
    let sig = [
        0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8, 0x83, 0xEC, 0x30, 0x56, 0x8B, 0xF1, 0x8B, 0x06, 0x8B,
        0x90, 0x11, 0x22, 0x33, 0x44, 0xC7, 0x44, 0x24, 0x10, 0xF1, 0x00, 0x00, 0x00, 0xFF, 0xD2,
        0x8B, 0x4D, 0x14, 0x51, 0x8B, 0x4D, 0x10, 0x8D, 0x54, 0x24, 0x40, 0x52, 0x8B, 0x55, 0x0C,
        0x51, 0x8B, 0x4D, 0x08, 0x52, 0x89, 0x44, 0x24, 0x18, 0x8B, 0x06,
    ];
    assert_eq!(sig.len(), 56);
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range.clone()]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "LOVEMILF");
    assert_eq!(candidates[0].address, 0x00400000 + off);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 12);
    assert!(hp.flags.contains(HookType::USING_STRING));

    let mut both = vec![0x90; 0x20];
    let head = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    both.extend_from_slice(&head);
    both.extend_from_slice(&sig);
    let range = ScanRange::new(0x00400000, both, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "NekoPack");
}
