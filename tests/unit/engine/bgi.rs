use super::*;
use crate::engine::test_support::{assert_wrong_arch, executable};
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_any_bgi_archive() {
    let adapter = BgiAdapter::new();
    let bgi = DetectionEvidence::new(Architecture::X64, ["bgi.dat"]);
    assert_eq!(adapter.detect(&bgi), DetectionResult::Match);
    let arc = DetectionEvidence::new(Architecture::X64, ["sysgrp.arc"]);
    assert_eq!(adapter.detect(&arc), DetectionResult::Match);
    let both = DetectionEvidence::new(Architecture::X64, ["bgi.dat", "sysgrp.arc"]);
    assert_eq!(adapter.detect(&both), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X64, ["game.exe"]);
    assert_eq!(adapter.detect(&miss), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn x86_is_explicitly_unsupported() {
    let input = DetectionEvidence::new(Architecture::X86, ["bgi.dat"]);
    assert_wrong_arch(
        BgiAdapter::new().detect(&input),
        Architecture::X64,
        Architecture::X86,
    );
}

#[test]
fn attach2_is_preferred_and_hooks_after_the_call() {
    let mut bytes = vec![0x41u8; 0x80];
    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    bytes[0x20..0x20 + BGI_2_SIGNATURE.len()].copy_from_slice(&BGI_2_SIGNATURE);

    let call_rel = (0x1010i64 - 0x1045i64) as i32;
    bytes[0x40] = 0xe8;
    bytes[0x41..0x45].copy_from_slice(&call_rel.to_le_bytes());
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = BgiAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1045);
    assert_eq!(candidates[0].config.name, "BGI");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING
            .union(HookType::CODEC_UTF16)
            .union(HookType::EMBED_ABLE)
            .union(HookType::EMBED_AFTER_NEW)
    );
    assert_eq!(
        candidates[0].config.embed_hook_font(),
        crate::embed::HookFontType::F_TEXTOUT_W
            | crate::embed::HookFontType::F_GET_TEXT_EXTENT_POINT32_W
    );
}

#[test]
fn attach2_requires_exactly_one_xref() {
    let mut bytes = vec![0x41u8; 0x100];
    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    bytes[0x20..0x20 + BGI_2_SIGNATURE.len()].copy_from_slice(&BGI_2_SIGNATURE);
    bytes[0x60..0x60 + BGI_1_SIGNATURE.len()].copy_from_slice(&BGI_1_SIGNATURE);
    for call_off in [0x40usize, 0x50usize] {
        let call_rel = (0x1010i64 - (0x1000 + call_off as i64 + 5)) as i32;
        bytes[call_off] = 0xe8;
        bytes[call_off + 1..call_off + 5].copy_from_slice(&call_rel.to_le_bytes());
    }
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = BgiAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1010);
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING.union(HookType::CODEC_UTF16)
    );
}

#[test]
fn attach1_falls_through_when_attach2_signature_absent() {
    let mut bytes = vec![0x41u8; 0x80];
    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    bytes[0x20..0x20 + BGI_1_SIGNATURE.len()].copy_from_slice(&BGI_1_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = BgiAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1010);
}

#[test]
fn bgi7_filter_drops_controls_marks_and_tags() {
    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_utf16(&[
        0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x000a, 0x25bc, 'A' as u16, '<' as u16, 'B' as u16,
        '>' as u16, 'C' as u16,
    ]);
    bgi7_filter(&mut buffer, &hp);
    assert_eq!(buffer.as_utf16(), vec!['A' as u16, 'C' as u16]);
}
