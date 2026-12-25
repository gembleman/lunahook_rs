use super::*;
use crate::engine::test_support::executable;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_accepts_file_or_resource_evidence() {
    let adapter = GodotAdapter::new();
    let hit = DetectionEvidence::new(Architecture::X64, ["game.pck"]);
    assert_eq!(adapter.detect(&hit), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X64, ["game.exe"]);
    assert_eq!(adapter.detect(&miss), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    let resource = DetectionEvidence::new(Architecture::X64, Vec::<String>::new())
        .with_resource_strings(["Godot Engine"]);
    assert_eq!(adapter.detect(&resource), DetectionResult::Match);
}

#[test]
fn discover_collects_all_three_strategies() {
    let mut bytes = vec![0x41u8; 0x200];
    bytes[0x20..0x20 + GODOT_X64_SIGNATURE.len()].copy_from_slice(&GODOT_X64_SIGNATURE);
    bytes[0x60..0x60 + GODOT2_SIGNATURE.len()].copy_from_slice(&GODOT2_SIGNATURE);

    bytes[0xa0..0xa0 + PUSH_R15_R12.len()].copy_from_slice(&PUSH_R15_R12);
    let string_addr = 0x10c0usize;
    let mut push = vec![0x68];
    push.extend_from_slice(&(string_addr as u32).to_le_bytes());
    bytes[0xb0..0xb5].copy_from_slice(&push);
    bytes[0xc0..0xc0 + SHAPED_TEXT_ADD_STRING.len()].copy_from_slice(SHAPED_TEXT_ADD_STRING);
    bytes[0xe0..0xe0 + CHECK_CODEC_U16.len()].copy_from_slice(&CHECK_CODEC_U16);

    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);
    let candidates = GodotAdapter::new().discover(&input).candidates().to_vec();

    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert_eq!(
        names,
        [
            "RichTextLabel_add_text",
            "Godot2_x64",
            "_shaped_text_add_string"
        ]
    );
    assert_eq!(candidates[0].address, 0x1020);
    assert_eq!(candidates[1].address, 0x1060);

    assert_eq!(candidates[2].address, 0x10a0);
    assert_eq!(
        candidates[2].config.extraction.encoding,
        SourceEncoding::Utf16
    );
    assert_eq!(
        candidates[2].config.extraction.indirect,
        Indirection::Indirect { index: 0 }
    );
}

#[test]
fn shaped_chain_prefers_u16_codec_and_falls_back_to_u32() {
    let mut bytes = vec![0x41u8; 0x200];
    bytes[0xa0..0xa0 + PUSH_R15_R12.len()].copy_from_slice(&PUSH_R15_R12);
    let string_addr = 0x10c0usize;
    let mut push = vec![0x68];
    push.extend_from_slice(&(string_addr as u32).to_le_bytes());
    bytes[0xb0..0xb5].copy_from_slice(&push);
    bytes[0xc0..0xc0 + SHAPED_TEXT_ADD_STRING.len()].copy_from_slice(SHAPED_TEXT_ADD_STRING);
    bytes[0xe0..0xe0 + CHECK_CODEC_U32.len()].copy_from_slice(&CHECK_CODEC_U32);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);
    let candidates = GodotAdapter::new().discover(&input).candidates().to_vec();
    let shaped = candidates
        .iter()
        .find(|c| c.config.name == "_shaped_text_add_string")
        .expect("shaped strategy runs");
    assert_eq!(shaped.config.extraction.encoding, SourceEncoding::Utf32);
}

#[test]
fn shaped_chain_searches_the_rdata_anchor_across_all_ranges() {
    let mut data = vec![0x41u8; 0x100];
    let string_addr = 0x3000_0040usize;
    data[0x40..0x40 + SHAPED_TEXT_ADD_STRING.len()].copy_from_slice(SHAPED_TEXT_ADD_STRING);
    let data_range = ScanRange::new(0x3000_0000, data, false).unwrap();

    let mut code = vec![0x41u8; 0x200];
    code[0xa0..0xa0 + PUSH_R15_R12.len()].copy_from_slice(&PUSH_R15_R12);
    let mut push = vec![0x68];
    push.extend_from_slice(&(string_addr as u32).to_le_bytes());
    code[0xb0..0xb5].copy_from_slice(&push);
    code[0xe0..0xe0 + CHECK_CODEC_U16.len()].copy_from_slice(&CHECK_CODEC_U16);
    let code_range = ScanRange::new(0x2000_0000, code, true).unwrap();

    let input = ScanEvidence::new(Architecture::X64, [data_range, code_range]);
    let candidates = GodotAdapter::new().discover(&input).candidates().to_vec();
    let shaped = candidates
        .iter()
        .find(|c| c.config.name == "_shaped_text_add_string")
        .expect("the .rdata anchor is found and the chain resolves");
    assert_eq!(shaped.address, 0x2000_00a0);
}

#[test]
fn shaped_chain_requires_aligned_prologue() {
    let mut bytes = vec![0x41u8; 0x200];
    let string_addr = 0x10c0usize;
    bytes[0xa4..0xa4 + PUSH_R15_R12.len()].copy_from_slice(&PUSH_R15_R12);
    let mut push = vec![0x68];
    push.extend_from_slice(&(string_addr as u32).to_le_bytes());
    bytes[0xb0..0xb5].copy_from_slice(&push);
    bytes[0xc0..0xc0 + SHAPED_TEXT_ADD_STRING.len()].copy_from_slice(SHAPED_TEXT_ADD_STRING);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);
    let candidates = GodotAdapter::new().discover(&input).candidates().to_vec();
    assert!(
        !candidates
            .iter()
            .any(|c| c.config.name == "_shaped_text_add_string")
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn godot_x64_text_fun_validates_length_before_emitting() {
    use crate::context::X64HookContext;

    let mut storage = [0u8; 12];
    storage[0..4].copy_from_slice(&2i32.to_le_bytes());
    storage[4..6].copy_from_slice(&('a' as u16).to_le_bytes());
    storage[6..8].copy_from_slice(&('b' as u16).to_le_bytes());
    storage[8..12].copy_from_slice(&0u32.to_le_bytes());
    let mut context: X64HookContext = unsafe { std::mem::zeroed() };
    context.rax = storage.as_ptr() as usize + 4;

    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_bytes(b"stale");
    godot_x64_text_fun(&context, &hp, &mut buffer, &mut None);
    assert_eq!(buffer.as_bytes(), b"a\x00b\x00");

    storage[0..4].copy_from_slice(&99i32.to_le_bytes());
    let mut untouched = FilterBuffer::from_bytes(b"stale");
    godot_x64_text_fun(&context, &hp, &mut untouched, &mut None);
    assert_eq!(untouched.as_bytes(), b"stale");
}

fn godot4_code_bytes() -> Vec<u8> {
    const FUNCTION_START: usize = 0x50;
    const LEA: usize = 0x70;
    const ANCHOR: usize = 0x180;
    let mut bytes = vec![0x41u8; 0x200];
    bytes[0x40..FUNCTION_START].fill(0xcc);
    let lea_addr = 0x1070usize;
    let string_addr = 0x1180usize;
    let disp = (string_addr - (lea_addr + 7)) as u32;
    bytes[LEA..LEA + 3].copy_from_slice(&[0x48, 0x8d, 0x15]);
    bytes[LEA + 3..LEA + 7].copy_from_slice(&disp.to_le_bytes());
    bytes[ANCHOR..ANCHOR + GODOT4_TEXT_SERVER_ANCHOR.len()]
        .copy_from_slice(GODOT4_TEXT_SERVER_ANCHOR);
    bytes
}

#[test]
fn godot4_discovery_hooks_function_start_enclosing_the_anchor_lea() {
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, godot4_code_bytes())]);
    let candidates = GodotAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    let hook = &candidates[0];
    assert_eq!(hook.address, 0x1050);
    assert_eq!(
        hook.config.name,
        "TextServerAdvanced::_shaped_text_add_string"
    );
    assert_eq!(
        hook.config.hook_type,
        HookType::USING_STRING
            | HookType::CODEC_UTF32
            | HookType::FULL_STRING
            | HookType::NO_CONTEXT
    );
    assert_eq!(
        hook.config.extraction.source,
        ExtractionSource::Register(Register::R8)
    );
    assert_eq!(hook.config.extraction.encoding, SourceEncoding::Utf32);
    assert!(hook.config.text_fun.is_some());
}

#[test]
fn godot4_discovery_fails_without_lea_or_function_boundary() {
    let mut no_lea = godot4_code_bytes();
    no_lea[0x70..0x73].fill(0x41);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, no_lea)]);
    assert!(GodotAdapter::new().discover(&input).candidates().is_empty());

    let mut no_boundary = godot4_code_bytes();
    no_boundary[0x40..0x50].fill(0x41);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, no_boundary)]);
    assert!(GodotAdapter::new().discover(&input).candidates().is_empty());
}

#[test]
fn godot4_discovery_is_ordered_after_godot2_and_before_shaped() {
    let mut bytes = godot4_code_bytes();
    bytes.resize(0x400, 0x41);
    bytes[0x200..0x200 + GODOT_X64_SIGNATURE.len()].copy_from_slice(&GODOT_X64_SIGNATURE);
    bytes[0x240..0x240 + GODOT2_SIGNATURE.len()].copy_from_slice(&GODOT2_SIGNATURE);
    bytes[0x2a0..0x2a0 + PUSH_R15_R12.len()].copy_from_slice(&PUSH_R15_R12);
    let mut push = vec![0x68];
    push.extend_from_slice(&0x1194u32.to_le_bytes());
    bytes[0x180 + GODOT4_TEXT_SERVER_ANCHOR.len()] = 0;
    bytes[0x2b0..0x2b5].copy_from_slice(&push);
    bytes[0x2e0..0x2e0 + CHECK_CODEC_U16.len()].copy_from_slice(&CHECK_CODEC_U16);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);
    let names: Vec<&str> = GodotAdapter::new()
        .discover(&input)
        .candidates()
        .iter()
        .map(|c| c.config.name)
        .collect();
    assert_eq!(
        names,
        [
            "RichTextLabel_add_text",
            "Godot2_x64",
            "TextServerAdvanced::_shaped_text_add_string",
            "_shaped_text_add_string"
        ]
    );
}

fn utf32(text: &str) -> Vec<u32> {
    text.chars().map(u32::from).collect()
}

#[test]
fn godot4_sanitize_drops_zero_width_line_separators_and_controls() {
    let input =
        utf32("a\u{200B}b\u{200F}c\u{2060}\u{2064}d\u{FEFF}e\u{2028}f\u{2029}g\nh\u{0}i\u{1f}j k");
    assert_eq!(godot4_sanitize(&input), utf32("abcdefghij k"));
    assert!(godot4_sanitize(&utf32("\u{200B}\n")).is_empty());
}

#[test]
fn godot4_emit_skips_prefix_of_previous_string_per_retaddr() {
    let last = Godot4Last::new(BTreeMap::new());
    let mut out = FilterBuffer::from_bytes(b"");
    godot4_emit(&last, 0x10, &utf32("안녕하세요"), &mut out);
    assert_eq!(out.as_bytes().len(), 5 * 4);

    let mut prefix = FilterBuffer::from_bytes(b"stale");
    godot4_emit(&last, 0x10, &utf32("안녕"), &mut prefix);
    assert_eq!(prefix.as_bytes(), b"stale");

    let mut longer = FilterBuffer::from_bytes(b"");
    godot4_emit(&last, 0x10, &utf32("안녕하세요!"), &mut longer);
    assert_eq!(longer.as_bytes().len(), 6 * 4);

    let mut other = FilterBuffer::from_bytes(b"");
    godot4_emit(&last, 0x20, &utf32("안녕"), &mut other);
    assert_eq!(other.as_bytes().len(), 2 * 4);

    let mut empty = FilterBuffer::from_bytes(b"stale");
    godot4_emit(&last, 0x30, &utf32("\u{200B}\u{2028}"), &mut empty);
    assert_eq!(empty.as_bytes(), b"stale");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn godot4_text_fun_reads_utf32_string_through_r8_pointer() {
    use crate::context::X64HookContext;

    let text = utf32("a\u{200B}b\u{1}c");
    let mut storage = vec![0u32; 2 + text.len()];
    storage[0..2].copy_from_slice(&[text.len() as u32, 0]);
    storage[2..].copy_from_slice(&text);
    let text_ptr = unsafe { storage.as_ptr().add(2) } as usize;
    let r8_slot = [text_ptr];
    let mut stack = [0x7000_0001usize];
    let mut context: X64HookContext = unsafe { std::mem::zeroed() };
    context.r8 = r8_slot.as_ptr() as usize;
    context.stack = stack.as_mut_ptr();

    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_bytes(b"");
    godot4_string_text_fun(&context, &hp, &mut buffer, &mut None);
    let expected: Vec<u8> = utf32("abc").iter().flat_map(|c| c.to_le_bytes()).collect();
    assert_eq!(buffer.as_bytes(), expected.as_slice());

    let mut again = FilterBuffer::from_bytes(b"stale");
    godot4_string_text_fun(&context, &hp, &mut again, &mut None);
    assert_eq!(again.as_bytes(), b"stale");
}
