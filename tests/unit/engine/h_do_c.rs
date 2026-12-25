use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_pak_and_the_copyright_resource() {
    let adapter = HDoCAdapter;
    let with_resource = DetectionEvidence::new(Architecture::X86, vec!["game.pak"])
        .with_resource_strings(["(C) Ｈ℃ 2011"]);
    assert_eq!(adapter.detect(&with_resource), DetectionResult::Match);

    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["cfg.pak", "scr.pak"]
        )),
        DetectionResult::NoMatch
    );
    assert_eq!(
        adapter.detect(
            &DetectionEvidence::new(Architecture::X86, vec!["game.exe"])
                .with_resource_strings(["(C) Ｈ℃ 2011"])
        ),
        DetectionResult::NoMatch
    );
    assert!(adapter.is_engine_certain());
}

#[test]
fn embed_hooks_every_border_checker_match_to_enclosing() {
    let adapter = HDoCAdapter;
    let mut bytes = vec![0x41; 0x800];
    let sig = crate::discovery::BytePattern::must_parse(EMBED_SIG);

    bytes[0x21c..0x220].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[0x220 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out =
        adapter.discover_with_export(&ScanEvidence::new(Architecture::X86, vec![range]), None);
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10220);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -12);
            assert!(param.flags.contains(HookType::EMBED_ABLE));
            assert_eq!(
                candidates[0].config.embed_hook_font(),
                crate::embed::HookFontType::F_GET_GLYPH_OUTLINE_A
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn nomal_requires_exactly_two_xrefs_with_shared_enclosing() {
    let adapter = HDoCAdapter;
    let mut bytes = vec![0x41; 0x1000];
    let glyph = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, glyph);
    let slot_le = (slot as u32).to_le_bytes();

    bytes[0x200..0x206]
        .copy_from_slice(&[0x8b, 0x31, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);

    bytes[0x160..0x165].copy_from_slice(&[0xb8, 0x68, 0x24, 0x00, 0x00]);

    for target in [0x100usize, 0x120] {
        let base = target - 4;
        bytes[base..base + 4].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

        let rel = (0x160i64 - (target as i64 + 5)) as u32;
        let rel_le = rel.to_le_bytes();
        bytes[target..target + 5]
            .copy_from_slice(&[0xe8, rel_le[0], rel_le[1], rel_le[2], rel_le[3]]);
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(glyph),
    );

    assert!(matches!(out, DiscoveryResult::NoMatch));
}

#[test]
fn nomal_hooks_when_xrefs_share_enclosing_function() {
    let adapter = HDoCAdapter;
    let mut bytes = vec![0x41; 0x1000];
    let glyph = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, glyph);
    let slot_le = (slot as u32).to_le_bytes();
    bytes[0x200..0x206]
        .copy_from_slice(&[0x8b, 0x31, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);
    bytes[0x160..0x165].copy_from_slice(&[0xb8, 0x68, 0x24, 0x00, 0x00]);

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    for target in [0x100usize, 0x108] {
        let rel = (0x160i64 - (target as i64 + 5)) as u32;
        let rel_le = rel.to_le_bytes();
        bytes[target..target + 5]
            .copy_from_slice(&[0xe8, rel_le[0], rel_le[1], rel_le[2], rel_le[3]]);
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(glyph),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10100);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 8);
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
