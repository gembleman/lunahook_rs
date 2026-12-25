use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_is_documented_no_match_and_uncertain() {
    let adapter = CefAdapter;
    let input = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&input), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn every_signature_match_yields_a_candidate_at_plus_four() {
    let base = 0x1000_0000usize;
    let mut bytes = vec![0x90u8; 0x2000];
    let sig_a = crate::discovery::BytePattern::must_parse(SIG_A);
    let raw_a = sig_a.bytes();

    bytes[0x100..0x100 + raw_a.len()].copy_from_slice(raw_a);
    bytes[0x300..0x300 + raw_a.len()].copy_from_slice(raw_a);
    let sig_b = crate::discovery::BytePattern::must_parse(SIG_B);
    let raw_b = sig_b.bytes();
    bytes[0x500..0x500 + raw_b.len()].copy_from_slice(raw_b);
    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    let res = CefAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 3);
    assert_eq!(candidates[0].address, base + 0x100 + ADDR_OFFSET);
    assert_eq!(candidates[1].address, base + 0x300 + ADDR_OFFSET);
    assert_eq!(candidates[2].address, base + 0x500 + ADDR_OFFSET);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert_eq!(hp.length_offset, 2);
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
}

#[test]
fn no_match_without_signatures() {
    let base = 0x1000_0000usize;
    let bytes = vec![0x90u8; 0x1000];
    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    assert_eq!(CefAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn filter_drops_exact_repeats_only() {
    let mut units: Vec<u8> = Vec::new();
    for unit in ['A' as u16, 'B' as u16] {
        units.extend_from_slice(&unit.to_le_bytes());
    }
    let mut buf = FilterBuffer::from_bytes(&units);
    cef_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), units);

    let mut buf = FilterBuffer::from_bytes(&units);
    cef_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"");
}
