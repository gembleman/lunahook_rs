use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_packs_gpk() {
    let adapter = OverflowAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Packs/script.GPK"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_emits_plus_one_and_raw_addresses() {
    let adapter = OverflowAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];

    let sp1 = [
        0xCC, 0x83, 0xEC, 0x10, 0x8B, 0x44, 0x24, 0x14, 0x53, 0x56, 0x50, 0x8B, 0xD9,
    ];
    let sp2 = [
        0xC7, 0x45, 0xDC, 0x00, 0x00, 0x00, 0x00, 0xEB, 0x09, 0x8B, 0x45, 0xDC, 0x83, 0xC0, 0x01,
        0x89, 0x45, 0xDC,
    ];
    bytes[0x100..0x100 + sp1.len()].copy_from_slice(&sp1);
    bytes[0x200..0x200 + sp2.len()].copy_from_slice(&sp2);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let mut addrs: Vec<usize> = res.candidates().iter().map(|c| c.address).collect();
    addrs.sort_unstable();
    assert_eq!(addrs, vec![base + 0x101, base + 0x200]);
    let configs = res.candidates();
    assert!(configs.iter().any(|c| {
        c.config.extraction.source == ExtractionSource::Stack(StackSlot::X86(X86StackSlot(21)))
    }));
    assert!(
        configs.iter().any(|c| c.config.name == "SekaiProject1"
            && c.config.hook_type.contains(HookType::NO_CONTEXT))
    );
}
