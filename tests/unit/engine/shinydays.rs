use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_the_shinydays_executable() {
    let adapter = ShinydaysAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, ["ShinyDays.exe"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn scan_process_name_matches_basename_and_8dot3_prefix() {
    let adapter = ShinydaysAdapter;
    let range = ScanRange::new(0x400000, [0x90], true).unwrap();
    for name in [r"C:\sample\ShInYdAyS-player.exe", r"C:\sample\SHINYD~1.EXE"] {
        let input = ScanEvidence::new(Architecture::X86, [range.clone()]).with_process_name(name);
        assert_eq!(
            adapter.detect_with_scan(&input),
            Some(DetectionResult::Match)
        );
    }
    for name in [r"C:\shinydays\game.exe", r"C:\sample\shinydx.exe"] {
        let input = ScanEvidence::new(Architecture::X86, [range.clone()]).with_process_name(name);
        assert_eq!(adapter.detect_with_scan(&input), None);
    }
    let file = DetectionEvidence::new(Architecture::X86, ["ShinyDays.exe"]);
    assert_eq!(adapter.detect(&file), DetectionResult::Match);
}

#[test]
fn signature_yields_candidate_at_plus_eight() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x90u8; 0x1000];
    let sig = crate::discovery::BytePattern::must_parse(SIG);
    let raw = sig.bytes();
    bytes[0x200..0x200 + raw.len()].copy_from_slice(raw);
    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    let res = ShinydaysAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200 + ADDR_OFFSET);
    assert_eq!(candidates[0].config.name, "ShinyDays");
    assert!(candidates[0].config.text_fun.is_some());
}

#[test]
fn filter_replaces_wide_newline_escape() {
    let mut units: Vec<u8> = Vec::new();
    for unit in ['\\' as u16, 'n' as u16, 'A' as u16] {
        units.extend_from_slice(&unit.to_le_bytes());
    }
    let mut buf = FilterBuffer::from_bytes(&units);
    shinydays_filter(&mut buf, &HookParam::default());
    let out = buf.as_bytes();
    let out_units: Vec<u16> = (0..out.len() / 2)
        .map(|i| u16::from_le_bytes([out[i * 2], out[i * 2 + 1]]))
        .collect();
    assert_eq!(out_units, vec!['\n' as u16, 'A' as u16]);
}
