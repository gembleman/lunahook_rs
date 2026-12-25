use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_four_files() {
    let adapter = WintersAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["MSG.dat", "SCR.ifx", "VFN.dat", "GRP.ifx"],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["MSG.dat"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_e8_relative_target() {
    let adapter = WintersAdapter;
    let base = 0x00400000usize;
    let call_at = base + 0x100;
    let target = base + 0x200;

    let rel = target.wrapping_sub(call_at + 24) as u32;
    let mut bytes = vec![0x41; 0x400];
    let mut sig = vec![
        0x4A, 0x8B, 0xDA, 0xC1, 0xE3, 0x02, 0x8D, 0x1C, 0x9B, 0x8B, 0xCB, 0x83, 0xC1, 0x11, 0xBA,
        0x19, 0x00, 0x00, 0x00, 0xE8,
    ];
    sig.extend_from_slice(&rel.to_le_bytes());
    let off = call_at - base;
    bytes[off..off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, target);
    assert_eq!(candidates[0].config.name, "Winters");
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn discover_falls_back_to_the_shl3_array() {
    let adapter = WintersAdapter;
    let base = 0x00400000usize;
    let call_at = base + 0x300;
    let target = base + 0x180;

    let rel = target.wrapping_sub(call_at + 28) as u32;
    let mut bytes = vec![0x41; 0x400];
    let mut sig: Vec<u8> = vec![
        0x4A, 0x8B, 0xDA, 0xC1, 0xE3, 0x03, 0x8D, 0x1C, 0x5B, 0x8B, 0xCB, 0x41, 0x81, 0xC1, 0x70,
        0x01, 0x00, 0x00, 0xBA, 0x27, 0x00, 0x00, 0x00, 0xE8,
    ];
    assert_eq!(sig.len(), 24);
    sig.extend_from_slice(&rel.to_le_bytes());
    assert_eq!(sig.len(), 28);
    let off = call_at - base;
    bytes[off..off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, target);
    assert_eq!(candidates[0].config.name, "Winters");
}
