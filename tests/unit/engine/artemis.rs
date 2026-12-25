use super::*;
use crate::engine::test_support::{assert_wrong_arch, executable};
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_pfs() {
    let adapter = ArtemisAdapter::new();
    let hit = DetectionEvidence::new(Architecture::X64, ["game.pfs"]);
    assert_eq!(adapter.detect(&hit), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X64, ["game.arc"]);
    assert_eq!(adapter.detect(&miss), DetectionResult::NoMatch);
}

#[test]
fn x86_is_explicitly_unsupported() {
    let input = DetectionEvidence::new(Architecture::X86, ["game.pfs"]);
    assert_wrong_arch(
        ArtemisAdapter::new().detect(&input),
        Architecture::X64,
        Architecture::X86,
    );
}

#[test]
fn artemis_64x_hooks_every_validated_match() {
    let mut bytes = vec![0x41u8; 0x200];
    bytes[0x10..0x14].copy_from_slice(&ARTEMIS_64X_PROLOGUE);
    bytes[0x40..0x40 + ARTEMIS_64X_SIGNATURE.len()].copy_from_slice(&ARTEMIS_64X_SIGNATURE);
    bytes[0x90..0x94].copy_from_slice(&ARTEMIS_64X_PROLOGUE);
    bytes[0xa0..0xa0 + ARTEMIS_64X_SIGNATURE.len()].copy_from_slice(&ARTEMIS_64X_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = ArtemisAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, 0x1012);
    assert_eq!(candidates[0].config.name, "Artemis64x");
    assert_eq!(candidates[1].address, 0x1092);
}

#[test]
fn hook2_runs_only_when_hook1_failed() {
    let mut bytes = vec![0x41u8; 0x80];
    bytes[0x20..0x20 + ARTEMIS_HOOK2_SIGNATURE.len()].copy_from_slice(&ARTEMIS_HOOK2_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = ArtemisAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1020);
    assert_eq!(candidates[0].config.name, "Artemis");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Rdx)
    );
}

#[test]
fn hook1_preferred_over_hook2_when_both_present() {
    let mut bytes = vec![0x41u8; 0x100];
    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    bytes[0x20..0x20 + ARTEMIS_HOOK_SIGNATURE.len()].copy_from_slice(&ARTEMIS_HOOK_SIGNATURE);
    bytes[0x60..0x60 + ARTEMIS_HOOK2_SIGNATURE.len()].copy_from_slice(&ARTEMIS_HOOK2_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = ArtemisAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1010);
    assert_eq!(candidates[0].config.name, "Artemis");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::R8)
    );
}

#[test]
fn filtercommon_drops_bracket_lines_and_digit_lines() {
    let hp = HookParam::new(0);
    let mut hp = hp;
    hp.flags.insert(HookType::CODEC_UTF8);

    let mut brackets = FilterBuffer::from_bytes("「」（）『』".as_bytes());
    artemis_filtercommon(&mut brackets, &hp);
    assert!(brackets.is_empty());

    let mut space = FilterBuffer::from_bytes("　".as_bytes());
    artemis_filtercommon(&mut space, &hp);
    assert!(space.is_empty());

    let mut digits = FilterBuffer::from_bytes(b"12345");
    artemis_filtercommon(&mut digits, &hp);
    assert!(digits.is_empty());

    let mut text = FilterBuffer::from_bytes("セリフ".as_bytes());
    artemis_filtercommon(&mut text, &hp);
    assert_eq!(text.as_bytes(), "セリフ".as_bytes());
}

#[test]
fn filtercommon_sjis_branch_drops_sjis_brackets() {
    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_bytes(b"\x81\x75\x81\x76\x81\x69\x81\x6a\x81\x77\x81\x78");
    artemis_filtercommon(&mut buffer, &hp);
    assert!(buffer.is_empty());
}

#[test]
fn filtercommon_dispatches_on_runtime_validity_not_declared_flags() {
    let mut utf8_declared = HookParam::new(0);
    utf8_declared.flags.insert(HookType::CODEC_UTF8);

    let mut sjis_space = FilterBuffer::from_bytes(b"\x81\x40");
    artemis_filtercommon(&mut sjis_space, &utf8_declared);
    assert!(sjis_space.is_empty());

    let hp = HookParam::new(0);
    let mut brackets = FilterBuffer::from_bytes("「」（）『』".as_bytes());
    artemis_filtercommon(&mut brackets, &hp);
    assert!(brackets.is_empty());

    let mut sjis_text = FilterBuffer::from_bytes(b"\x82\xa0\x82\xb2");
    artemis_filtercommon(&mut sjis_text, &utf8_declared);
    assert_eq!(sjis_text.as_bytes(), b"\x82\xa0\x82\xb2");
}
