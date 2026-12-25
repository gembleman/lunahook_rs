use super::*;
use crate::engine::DetectionEvidence;
use crate::engine::test_support::{detection, evidence, executable};

fn pad_boundary(bytes: &mut [u8], entry: usize) {
    bytes[entry - 4..entry].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
}

fn write_call(bytes: &mut [u8], call: usize, slot: usize, entry: usize) {
    bytes[call] = 0xff;
    bytes[call + 1] = 0x15;
    bytes[call + 2..call + 6].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[entry..entry + 4].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0x55]);
}

fn write_dword(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn detect_requires_agerc_dll_at_the_x86_gate() {
    let adapter = EushullyAdapter;
    assert_eq!(
        adapter.detect(&detection(&["AGERC.DLL"])),
        DetectionResult::Match
    );

    assert_eq!(
        adapter.detect(&detection(&["data00.p"])),
        DetectionResult::NoMatch
    );

    let x64 = DetectionEvidence::new(Architecture::X64, ["AGERC.DLL"]);
    assert!(matches!(
        adapter.detect(&x64),
        DetectionResult::Unsupported { .. }
    ));

    assert!(adapter.is_engine_certain());
}

#[test]
fn arc_game_engine_carries_embed_font_to_the_wire_param() {
    for config in [
        HookConfig::arc_game_engine(),
        HookConfig::arc_game_engine_other(),
    ] {
        let param = config.hook_param(0x1000_0000).unwrap();
        assert_eq!(param.embed_hook_font, EUSHOLLY_EMBED_HOOK_FONT);
        let raw = crate::params::RawHookParam::from(&param);
        assert_eq!(raw.embed_hook_font, EUSHOLLY_EMBED_HOOK_FONT.bits() as u64);
    }
    assert!(
        HookConfig::eushully_pc()
            .hook_param(0x1000_0000)
            .unwrap()
            .embed_hook_font
            .is_empty()
    );
}

fn chain_fixture(base: usize) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x120000];
    let fun_a = base + 0x4000;
    let fun_b = base + 0x5000;
    let slot_a = base + 0x3000;
    let slot_b = base + 0x3100;
    write_dword(&mut bytes, 0x3000, fun_a as u32);
    write_dword(&mut bytes, 0x3100, fun_b as u32);
    write_call(&mut bytes, 0x2000, slot_a, 0x1f00);
    write_call(&mut bytes, 0x112000, slot_a, 0x111f00);
    write_dword(&mut bytes, 0x111f80, ARCGAME_MARKER);
    write_call(&mut bytes, 0x118000, slot_b, 0x117d00);
    write_call(&mut bytes, 0x118085, slot_b, 0x117d00);
    bytes
}

#[test]
fn insert_eushully_hook_finds_the_last_caller_chains_and_refines() {
    let base = 0x100000usize;
    let bytes = chain_fixture(base);
    let out = insert_eushully_hook(
        &evidence(vec![executable(base, bytes)]),
        base + 0x4000,
        base + 0x5000,
    );
    assert_eq!(out.len(), 2);

    assert_eq!(out[0].address, base + 0x111f83);
    assert_eq!(out[0].config.name, "ARCGameEngine");
    assert_eq!(
        out[0].config.hook_type,
        HookType::USING_STRING
            .union(HookType::FIXING_SPLIT)
            .union(HookType::EMBED_ABLE)
            .union(HookType::EMBED_AFTER_NEW)
            .union(HookType::EMBED_DYNA_SJIS)
    );
    assert_eq!(
        out[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
    );

    assert_eq!(out[1].address, base + 0x118085);
    assert_eq!(out[1].config.name, "ARCGameEngine_other");
    assert_eq!(
        out[1].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6)))
    );
}

#[test]
fn insert_eushully_hook_is_empty_without_an_exttext_point_a_caller() {
    let base = 0x100000usize;
    let bytes = chain_fixture(base);

    let mut bytes = bytes;
    let fun_a = base + 0x4000;
    write_dword(&mut bytes, 0x3000, (fun_a + 0x1000) as u32);
    let out = insert_eushully_hook(
        &evidence(vec![executable(base, bytes)]),
        base + 0x4000,
        base + 0x5000,
    );
    assert!(out.is_empty());
}

#[test]
fn tenmei_resolves_to_the_enclosing_function() {
    let base = 0x100000usize;
    let sig = crate::discovery::BytePattern::must_parse(TENMEI_SIG);
    let mut bytes = vec![0x41; 0x4000];
    let at = 0x1200usize;
    bytes[at..at + sig.len()].copy_from_slice(sig.bytes());
    pad_boundary(&mut bytes, at);
    let candidate = tenmei(&evidence(vec![executable(base, bytes)])).unwrap();
    assert_eq!(candidate.address, base + at);
    assert_eq!(candidate.config.name, "TENMEI");
    assert_eq!(
        candidate.config.hook_type,
        HookType::USING_STRING
            .union(HookType::USING_SPLIT)
            .union(HookType::NO_CONTEXT)
    );
    assert_eq!(
        candidate.config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5)))
    );
    assert_eq!(
        candidate.config.split,
        Some(crate::engine::config::SplitSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            indirect: None,
        })
    );

    assert!(tenmei(&evidence(vec![executable(base, vec![0x41; 0x4000])])).is_none());
}

#[test]
fn discover_full_runs_the_eager_pair_and_skips_pchooks() {
    let adapter = EushullyAdapter;
    let base = 0x100000usize;

    let mut bytes = chain_fixture(base);
    let sig = crate::discovery::BytePattern::must_parse(TENMEI_SIG);
    let at = 0x1300usize;
    bytes[at..at + sig.len()].copy_from_slice(sig.bytes());
    pad_boundary(&mut bytes, at);
    let result = adapter.discover_full(
        &evidence(vec![executable(base, bytes)]),
        Some(base + 0x4000),
        Some(base + 0x5000),
        Some(base + 0x6000),
        Some(base + 0x7000),
    );
    let candidates = result.candidates().to_vec();

    assert_eq!(candidates.len(), 3);
    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert_eq!(
        names,
        vec!["ARCGameEngine", "ARCGameEngine_other", "TENMEI"]
    );
    assert!(!names.contains(&"eushully"));
}

#[test]
#[allow(unpredictable_function_pointer_comparisons)]
fn discover_full_falls_back_to_pchooks_when_the_eager_pair_misses() {
    let adapter = EushullyAdapter;
    let base = 0x100000usize;

    let bytes = vec![0x41; 0x120000];
    let result = adapter.discover_full(
        &evidence(vec![executable(base, bytes)]),
        Some(base + 0x4000),
        Some(base + 0x5000),
        Some(base + 0x6000),
        Some(base + 0x7000),
    );
    let candidates = result.candidates().to_vec();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x6000);
    assert_eq!(candidates[0].config.name, "eushully");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING | HookType::CODEC_UTF16
    );
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3)))
    );
    assert_eq!(candidates[1].address, base + 0x7000);
    assert_eq!(
        candidates[1].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
    );
    assert_eq!(
        candidates[0].config.filter, candidates[1].config.filter,
        "the second pchooks hook reuses the first's filter"
    );
}

#[test]
fn discover_full_skips_an_absent_pchooks_export() {
    let adapter = EushullyAdapter;
    let base = 0x100000usize;
    let bytes = vec![0x41; 0x120000];

    let result = adapter.discover_full(
        &evidence(vec![executable(base, bytes)]),
        Some(base + 0x4000),
        Some(base + 0x5000),
        Some(base + 0x6000),
        None,
    );
    let candidates = result.candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x6000);
}

#[test]
fn tenmei_filter_restores_the_space_pair_and_strips_newlines() {
    let mut buf = FilterBuffer::from_bytes(b"abc\xf0\x41\xf0\x43 def\xf0\x40\nghi");
    tenmei_filter(&mut buf, &HookParam::new(0));
    assert_eq!(buf.as_bytes(), b"abc\x81\x5c\x81\x5c defghi");
}

#[test]
fn pc_filter_remaps_the_private_use_dashes_and_ellipsis() {
    let mut buf = FilterBuffer::from_utf16(&[0x41, 0xe001, 0x42, 0xe003, 0x43, 0xe000, 0x44]);
    eushully_pc_filter(&mut buf, &HookParam::new(0));
    assert_eq!(
        buf.as_utf16(),
        vec![0x41, 0x2014, 0x42, 0x2014, 0x43, 0x2026, 0x44]
    );
}
