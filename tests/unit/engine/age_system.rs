use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_four_pac_files() {
    let adapter = AgeSystemAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["Agrd.pac", "vic.pac", "se.pac", "mus.pac"],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["Agrd.pac", "vic.pac", "se.pac"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn discover_via_glyph_mov_anchor_then_two_level_xref() {
    let adapter = AgeSystemAdapter;
    let mut bytes = vec![0x41; 0x400];
    let glyph = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, glyph);
    let slot_le = (slot as u32).to_le_bytes();

    bytes[0x200..0x206]
        .copy_from_slice(&[0x8b, 0x1d, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);

    bytes[0x1dc..0x1e0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    bytes[0x100..0x105].copy_from_slice(&[0xe8, 0xdb, 0x00, 0x00, 0x00]);

    bytes[0xdc..0xe0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(glyph),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x100e0);
            assert_eq!(candidates[0].config.name, "AGE_System");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 12);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::EMBED_ABLE));
            assert!(param.flags.contains(HookType::EMBED_DYNA_SJIS));
            assert!(param.flags.contains(HookType::EMBED_AFTER_NEW));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_via_mbsnextc_body_with_exactly_two_xrefs() {
    let adapter = AgeSystemAdapter;
    let mut bytes = vec![0x41; 0x400];

    let sig = crate::discovery::BytePattern::must_parse(MBS_NEXTC_SIG);
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[0x300 + i] = *b;
    }

    bytes[0x100..0x105].copy_from_slice(&[0xe8, 0xfb, 0x01, 0x00, 0x00]);
    bytes[0x150..0x155].copy_from_slice(&[0xe8, 0xab, 0x01, 0x00, 0x00]);

    bytes[0xec..0xf0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    bytes[0x60..0x65].copy_from_slice(&[0xe8, 0x8b, 0x00, 0x00, 0x00]);

    bytes[0x3c..0x40].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out =
        adapter.discover_with_export(&ScanEvidence::new(Architecture::X86, vec![range]), None);
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10040);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_rejects_when_second_level_has_wrong_caller_count() {
    let adapter = AgeSystemAdapter;
    let mut bytes = vec![0x41; 0x400];
    let glyph = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, glyph);
    let slot_le = (slot as u32).to_le_bytes();
    bytes[0x200..0x206]
        .copy_from_slice(&[0x8b, 0x1d, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);
    bytes[0x1dc..0x1e0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    bytes[0x100..0x105].copy_from_slice(&[0xe8, 0xdb, 0x00, 0x00, 0x00]);
    bytes[0x150..0x155].copy_from_slice(&[0xe8, 0x8b, 0x00, 0x00, 0x00]);

    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(glyph),
    );
    assert!(matches!(out, DiscoveryResult::NoMatch));
}
