use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_pack_fpk() {
    let adapter = InterheartAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Pack/script.fpk"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_call_site_only_when_marker_matches() {
    let adapter = InterheartAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x200];

    let marker_at = base + 0x180;
    bytes[0x180..0x182].copy_from_slice(MARKER);

    let sig = [
        0x50,
        0x8D,
        0x4D,
        0x10,
        0xE8,
        0x11,
        0x22,
        0x33,
        0x44,
        0x68,
        (marker_at & 0xff) as u8,
        ((marker_at >> 8) & 0xff) as u8,
        ((marker_at >> 16) & 0xff) as u8,
        ((marker_at >> 24) & 0xff) as u8,
        0x8D,
        0x4D,
        0x10,
        0xE8,
    ];
    let off = 0x20usize;
    bytes[off..off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, base + off + 4);
    assert_eq!(candidates[0].config.name, "Interheart");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Edx)
    );
}

#[test]
fn discover_skips_match_with_non_marker_push() {
    let adapter = InterheartAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x200];
    let marker_at = base + 0x180;
    bytes[0x180..0x182].copy_from_slice(b"NG");
    let sig = [
        0x50,
        0x8D,
        0x4D,
        0x10,
        0xE8,
        0x11,
        0x22,
        0x33,
        0x44,
        0x68,
        (marker_at & 0xff) as u8,
        ((marker_at >> 8) & 0xff) as u8,
        ((marker_at >> 16) & 0xff) as u8,
        ((marker_at >> 24) & 0xff) as u8,
        0x8D,
        0x4D,
        0x10,
        0xE8,
    ];
    let off = 0x20usize;
    bytes[off..off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}
