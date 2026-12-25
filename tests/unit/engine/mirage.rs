use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_five_targets() {
    let adapter = MirageAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "anim/anm.pk",
            "misc/bg.pk",
            "movie/op.mj",
            "sound/env.pk",
            "voice/voice.pk",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["anim/anm.pk", "misc/bg.pk"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_caller_entry_plus_four() {
    let adapter = MirageAdapter;
    let base = 0x00400000usize;

    let slot = base + 0x800;
    let textout = 0x7777_0000usize;

    let entry = base + 0x1010;
    let mut bytes = vec![0x41; 0x2000];
    bytes[0x800..0x804].copy_from_slice(&(textout as u32).to_le_bytes());

    let call_off = 0x1200usize - 6;
    let dispatch = [
        0xFF,
        0x15,
        (slot & 0xff) as u8,
        ((slot >> 8) & 0xff) as u8,
        ((slot >> 16) & 0xff) as u8,
        ((slot >> 24) & 0xff) as u8,
    ];
    bytes[call_off..call_off + 6].copy_from_slice(&dispatch);

    let sig = entry - base - 4;
    bytes[sig..sig + 4].copy_from_slice(&[0x90; 4]);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover_with_export(&input, Some(textout));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, entry);
    assert_eq!(candidates[0].config.name, "mirage");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
}
