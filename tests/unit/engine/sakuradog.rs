use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_eight_files() {
    let adapter = SakuradogAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "SE.dat",
            "GRP.dat",
            "SNR.dat",
            "VOICE.dat",
            "BGM.dat",
            "DATA.dat",
            "ADV.inf",
            "ADV.exe",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["SE.dat"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_without_export_is_nomatch() {
    let adapter = SakuradogAdapter;
    let range = ScanRange::new(0x00400000, vec![0x41; 0x100], true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn discover_hooks_push_sequence_match_plus_six() {
    let adapter = SakuradogAdapter;
    let base = 0x00400000usize;
    let glyph = 0x7777_0000usize;
    let mut bytes = vec![0x41; 0x200];
    let pat: Vec<u8> = vec![0x57, 0x50, 0x6A, 0x06, 0x56, 0x53, 0xFF, 0x15]
        .into_iter()
        .chain((glyph as u32).to_le_bytes())
        .collect();
    let off = 0x40usize;
    bytes[off..off + pat.len()].copy_from_slice(&pat);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover_with_export(&input, Some(glyph));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, base + off + 6);
    assert_eq!(candidates[0].config.name, "Sakuradog");
    assert!(candidates[0].config.split.is_some());
}
