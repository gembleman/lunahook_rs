use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_voice_pck_file() {
    let adapter = AnimAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["voice/a.pck"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X86, vec!["data.bin"]);
    assert_eq!(adapter.detect(&miss), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_prefers_anim1_then_always_adds_anim3() {
    let adapter = AnimAdapter;
    let mut bytes = vec![0x41; 0x400];
    let a1 = crate::discovery::BytePattern::must_parse(ANIM1_SIG);
    for (i, b) in a1.bytes().iter().enumerate() {
        bytes[0x100 + i] = *b;
    }
    let a3 = crate::discovery::BytePattern::must_parse(ANIM3_SIG);

    for (i, b) in a3.bytes().iter().enumerate() {
        bytes[0x2f0 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].address, 0x1010a);
            assert_eq!(candidates[0].config.name, "Anim");
            assert_eq!(candidates[1].address, 0x102f1);
            assert_eq!(candidates[1].config.name, "Anim3");
            let p0 = candidates[0].config.hook_param(0).unwrap();
            assert!(p0.flags.contains(HookType::EMBED_AFTER_OVERWRITE));
            assert_eq!(
                candidates[0].config.embed_hook_font(),
                crate::embed::HookFontType::F_GET_GLYPH_OUTLINE_A
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_falls_back_to_anim2_when_anim1_absent() {
    let adapter = AnimAdapter;
    let mut bytes = vec![0x41; 0x400];
    let a2 = crate::discovery::BytePattern::must_parse(ANIM2_SIG);
    for (i, b) in a2.bytes().iter().enumerate() {
        bytes[0x100 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x1010a);
            assert_eq!(candidates[0].config.name, "Anim2");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn anim3_filter_applies_control_code_transforms() {
    let hp = HookParam::default();
    let mut buf = FilterBuffer::from_bytes(b"A\x81\x40X@n\x81\x42@b\x81\x48\x81\x49Z");
    anim3_filter(&mut buf, &hp);

    assert_eq!(buf.as_bytes(), b"A. ?!Z".to_vec());
}
