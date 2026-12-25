use super::*;
use crate::engine::test_support::executable;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_files_pak() {
    let adapter = LucasystemAdapter::new();
    let hit = DetectionEvidence::new(Architecture::X64, ["files/game.PAK"]);
    assert_eq!(adapter.detect(&hit), DetectionResult::Match);
    let lower = DetectionEvidence::new(Architecture::X64, ["files/game.pak"]);
    assert_eq!(adapter.detect(&lower), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X64, ["files/game.arc"]);
    assert_eq!(adapter.detect(&miss), DetectionResult::NoMatch);
    let wrong_dir = DetectionEvidence::new(Architecture::X64, ["data/game.PAK"]);
    assert_eq!(adapter.detect(&wrong_dir), DetectionResult::NoMatch);
}

fn place_signature(bytes: &mut [u8], sig_off: usize, check: u8) {
    bytes[sig_off..sig_off + LUCASYSTEM_SIGNATURE.len()].copy_from_slice(&LUCASYSTEM_SIGNATURE);
    bytes[sig_off + 11] = check;
}

#[test]
fn discover_hooks_every_validated_match_via_both_prologue_shapes() {
    let mut bytes = vec![0x41u8; 0x200];
    bytes[0x10..0x12].copy_from_slice(&CC_CC);
    place_signature(&mut bytes, 0x30, 0x00);
    bytes[0x40..0x40 + PUSH_PROLOGUE.len()].copy_from_slice(&PUSH_PROLOGUE);
    place_signature(&mut bytes, 0x60, 0x01);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = LucasystemAdapter::new()
        .discover(&input)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, 0x1012);
    assert_eq!(candidates[1].address, 0x1040);
    for candidate in &candidates {
        assert_eq!(candidate.config.name, "LucaSystem");
        assert_eq!(
            candidate.config.hook_type,
            HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW)
                .union(HookType::FULL_STRING)
        );
        assert!(candidate.config.text_fun.is_some());
    }
}

#[test]
fn discover_skips_bad_check_byte_and_deduplicates() {
    let mut bytes = vec![0x41u8; 0x200];
    place_signature(&mut bytes, 0x20, 0x02);
    bytes[0x40..0x42].copy_from_slice(&CC_CC);
    place_signature(&mut bytes, 0x60, 0x00);
    place_signature(&mut bytes, 0x70, 0x00);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = LucasystemAdapter::new()
        .discover(&input)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1042);
}

#[test]
fn discover_requires_at_least_one_prologue() {
    let mut bytes = vec![0x41u8; 0x200];
    place_signature(&mut bytes, 0x100, 0x00);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    assert_eq!(
        LucasystemAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn ig64_filter_collapses_ruby_brackets_names_and_replaces_quotes() {
    let hp = HookParam::new(0);
    let run = |text: &str| {
        let mut buffer = FilterBuffer::from_utf16(&text.encode_utf16().collect::<Vec<_>>());
        ig64_filter(&mut buffer, &hp);
        String::from_utf16_lossy(&buffer.as_utf16())
    };
    assert_eq!(run("$[a$/b$]"), "a");
    assert_eq!(run("$[名前$/(なまえ)$] の話"), "名前 の話");
    assert_eq!(run("@name@"), "【name】");
    assert_eq!(run("@甲@と@乙@"), "【甲】と【乙】");
    assert_eq!(run("\u{275d}はい\u{275e}"), "\"はい\"");
}

fn langsplit_range(bytes: Vec<u8>) -> ScanRange {
    executable(0x1000, bytes)
}

#[test]
fn find_langsplit_needs_02_variant_before_the_03_match() {
    let mut bytes = vec![0x41u8; 0x600];
    bytes[0x20..0x27].copy_from_slice(&[0x83, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x02]);
    bytes[0x80..0x87].copy_from_slice(&[0x83, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x03]);
    assert_eq!(find_langsplit(&langsplit_range(bytes), 0x1000), 0x1234);
}

#[test]
fn find_langsplit_returns_zero_when_not_found_or_only_03() {
    let none = vec![0x41u8; 0x600];
    assert_eq!(find_langsplit(&langsplit_range(none), 0x1000), 0);

    let mut only03 = vec![0x41u8; 0x600];
    only03[0x80..0x87].copy_from_slice(&[0x83, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x03]);
    assert_eq!(find_langsplit(&langsplit_range(only03), 0x1000), 0);

    let mut other_disp = vec![0x41u8; 0x600];
    other_disp[0x20..0x27].copy_from_slice(&[0x83, 0xb8, 0x78, 0x56, 0x00, 0x00, 0x02]);
    other_disp[0x80..0x87].copy_from_slice(&[0x83, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x03]);
    assert_eq!(find_langsplit(&langsplit_range(other_disp), 0x1000), 0);

    let mut late = vec![0x41u8; 0x800];
    late[0x20..0x27].copy_from_slice(&[0x83, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x02]);
    late[0x600..0x607].copy_from_slice(&[0x83, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x03]);
    assert_eq!(find_langsplit(&langsplit_range(late), 0x1000), 0);
}

#[test]
fn discover_records_langsplit_offset_per_hook_address() {
    let mut bytes = vec![0x41u8; 0x700];
    bytes[0x10..0x12].copy_from_slice(&CC_CC);
    bytes[0x20..0x27].copy_from_slice(&[0x83, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x02]);
    bytes[0x80..0x87].copy_from_slice(&[0x83, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x03]);
    place_signature(&mut bytes, 0x100, 0x00);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x0051_0000, bytes)]);
    let candidates = LucasystemAdapter::new()
        .discover(&input)
        .candidates()
        .to_vec();
    assert_eq!(candidates[0].address, 0x0051_0012);
    let offsets = LANG_SPLIT_OFFSETS.lock().unwrap();
    assert_eq!(offsets.get(&0x0051_0012), Some(&0x1234));
}

#[cfg(target_arch = "x86_64")]
#[test]
fn text_fun_reads_rdx_string_and_splits_from_rcx_offset() {
    let text: Vec<u16> = "こんにちは\u{0}".encode_utf16().collect();
    let object = [0i32, 0, -7, 0];
    let hook_address = 0x7777_0001usize;
    LANG_SPLIT_OFFSETS.lock().unwrap().insert(hook_address, 8);

    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.rdx = text.as_ptr() as usize;
    context.rcx = object.as_ptr() as usize;
    let hp = HookParam::new(hook_address);
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    ig64_text_fun(&context, &hp, &mut buffer, &mut split);
    assert_eq!(String::from_utf16_lossy(&buffer.as_utf16()), "こんにちは");
    assert_eq!(split, Some(-7i32 as isize as usize));

    let other = HookParam::new(hook_address + 1);
    let mut split = None;
    ig64_text_fun(&context, &other, &mut FilterBuffer::new(), &mut split);
    assert_eq!(split, None);
}
