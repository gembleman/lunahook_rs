use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_merrouge_file_all() {
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["bmp/a.pak", "cv/b.pcv", "scenario/c.txt", "SE/d.wav"],
    );
    assert_eq!(MerRougeAdapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["bmp/a.pak"]);
    assert_eq!(MerRougeAdapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn merrouge_hooks_the_textout_export_with_stack_four_text_fun() {
    let base = 0x00400000usize;
    let textout = base + 0x1000;
    let range = ScanRange::new(base, vec![0x90; 0x100], true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = MerRougeAdapter.discover_with_export(&input, Some(textout));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, textout);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 16);
    assert!(candidates[0].config.text_fun.is_some());

    let none = MerRougeAdapter.discover(&input);
    assert_eq!(none, DiscoveryResult::NoMatch);
}
