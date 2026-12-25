use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_three_har() {
    let adapter = DiskdreamAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["system.har", "Graphic.har", "wave01.har"],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["system.har"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_push_of_frame_skip_constant() {
    let adapter = DiskdreamAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];

    let func_start = base + 0x300;
    bytes[func_start - base..func_start - base + 3].copy_from_slice(&[0x55, 0x8b, 0xec]);

    let const_addr = base + 0x80;
    let push_addr = base + 0x350;
    let mut push = vec![0x68];
    push.extend_from_slice(&(const_addr as u32).to_le_bytes());
    bytes[push_addr - base..push_addr - base + 5].copy_from_slice(&push);

    bytes[0x80..0x80 + FRAME_SKIP.len()].copy_from_slice(FRAME_SKIP);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, func_start);
    assert_eq!(candidates[0].config.name, "Diskdream");
    assert_eq!(
        candidates[0].config.extraction.encoding,
        SourceEncoding::Ansi { codepage: 932 }
    );
}

#[test]
fn filter_keeps_only_shift_jis_lead() {
    let mut lead = FilterBuffer::from_bytes(&[0x81, 0x40]);
    let mut ascii = FilterBuffer::from_bytes(b"hello");
    let hp = HookParam::default();
    diskdream_filter(&mut lead, &hp);
    diskdream_filter(&mut ascii, &hp);
    assert!(ascii.is_empty());
    assert_eq!(lead.as_bytes(), &[0x81, 0x40]);
}
