use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_pk_archives() {
    let adapter = AgsAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["voice/01.pk", "sound/x.pk"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_relative_caller_to_funcstart() {
    let adapter = AgsAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x800];

    bytes[0x100..0x103].copy_from_slice(&[0x55, 0x8B, 0xEC]);

    bytes[0x103..0x10a].copy_from_slice(&[0x83, 0xEC, 0x38, 0x53, 0x56, 0x8B, 0xF1]);

    let caller_at = 0x180usize;
    let target = base + 0x100;
    let caller_pattern = [0xFF, 0x75, 0x08, 0x8B, 0xCE];
    bytes[caller_at..caller_at + caller_pattern.len()].copy_from_slice(&caller_pattern);
    bytes[caller_at + 5] = 0xE8;

    let rel = (target as u32)
        .wrapping_sub((base + caller_at) as u32)
        .wrapping_sub(10);
    bytes[caller_at + 6..caller_at + 10].copy_from_slice(&rel.to_le_bytes());
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Eax)
    );
}
