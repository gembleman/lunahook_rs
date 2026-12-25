use super::*;
use crate::engine::DetectionEvidence;
use crate::engine::test_support::{assert_wrong_arch, evidence, executable};

#[test]
fn detect_requires_both_arc_files_and_gates_x64() {
    let adapter = MajiroAdapter;

    let both = DetectionEvidence::new(Architecture::X86, ["data.arc", "stream1.arc"]);
    assert_eq!(adapter.detect(&both), DetectionResult::Match);
    let both_plain = DetectionEvidence::new(Architecture::X86, ["data.arc", "stream.arc"]);
    assert_eq!(adapter.detect(&both_plain), DetectionResult::Match);
    let one = DetectionEvidence::new(Architecture::X86, ["data.arc"]);
    assert_eq!(adapter.detect(&one), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X86, ["readme.txt"]);
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    let x64 = DetectionEvidence::new(Architecture::X64, ["data.arc", "stream.arc"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn b2_config_preserves_flags_and_ecx_source() {
    let config = HookConfig::majiro3();
    assert_eq!(config.name, "majiro3");
    assert_eq!(
        config.hook_type,
        HookType::USING_STRING.union(HookType::NO_CONTEXT)
    );
    assert_eq!(
        config.extraction.source,
        ExtractionSource::Register(Register::Ecx)
    );
    let param = config.hook_param(0x1000).unwrap();
    assert_eq!(param.offset, Register::Ecx.reg_offset());
    assert!(param.flags.contains(HookType::USING_STRING));
}

#[test]
fn old_font_split_masks_font_structure_words() {
    let mut buf = [0u8; 96];
    buf[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    buf[72..76].copy_from_slice(&0x00ab_cdefu32.to_le_bytes());

    assert_eq!(majiro_old_font_split(buf.as_ptr() as usize), 0x0055_e678);
}

#[test]
fn new_font_split_masks_by_fixed_words() {
    let mut buf = [0u8; 96];
    buf[48..52].copy_from_slice(&0x0000_00aau32.to_le_bytes());
    buf[64..68].copy_from_slice(&0xff00_0000u32.to_le_bytes());
    assert_eq!(majiro_new_font_split(buf.as_ptr() as usize), 0xff00_00aa);
}

#[cfg(target_arch = "x86_64")]
fn trace_context() -> (crate::context::X64HookContext, Vec<usize>) {
    let stack = vec![0usize; 128];
    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_ptr() as *mut usize;
    (context, stack)
}

#[cfg(target_arch = "x86_64")]
fn game_map() -> Vec<u8> {
    vec![0u8; 0x400]
}

#[test]
#[cfg(target_arch = "x86_64")]
fn old_text_fun_fills_buffer_and_old_font_split() {
    let mut map = game_map();
    map[0x10..0x16].copy_from_slice(b"hello\0");
    map[0x100 + 40..0x100 + 44].copy_from_slice(&0x0000_00bbu32.to_le_bytes());
    map[0x100 + 72..0x100 + 76].copy_from_slice(&0x0100_0000u32.to_le_bytes());
    let base = map.as_ptr() as usize;
    let (mut context, mut stack) = trace_context();

    stack[3] = base + 0x10;
    stack[1] = base + 0x100;
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    majiro_old_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hello");

    assert_eq!(split, Some(0x0080_00bb));
}

#[test]
#[cfg(target_arch = "x86_64")]
fn new_text_fun_uses_new_font_split_or_base_plus_5c() {
    let mut map = game_map();
    map[0x10..0x10 + 13].copy_from_slice("テキスト\0".as_bytes());
    map[0x200 + 48..0x200 + 52].copy_from_slice(&0x0000_00ccu32.to_le_bytes());
    map[0x200 + 64..0x200 + 68].copy_from_slice(&0x00ab_0000u32.to_le_bytes());
    let base = map.as_ptr() as usize;
    let (mut context, mut stack) = trace_context();
    stack[3] = base + 0x10;
    stack[4] = base + 0x200;
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    majiro_new_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), "テキスト".as_bytes());

    assert_eq!(split, Some(0x00ab_00cc));

    let (mut context, mut stack) = trace_context();
    stack[3] = base + 0x10;
    stack[4] = 0;
    let stack_ptr = stack.as_mut_ptr() as usize;
    unsafe {
        ((stack_ptr as *mut u8).add(0x5c) as *mut u32).write_unaligned(0xdead_beef);
    }
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    majiro_new_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(0xdead_beef));
}

#[test]
#[cfg(target_arch = "x86_64")]
fn majiro3_text_fun_reads_reg_and_splits_brackets() {
    let mut map = game_map();

    map[0x20] = 0x81;
    map[0x21] = 0x79;
    map[0x22] = b'D';
    map[0x23] = 0;
    let base = map.as_ptr() as usize;
    let (mut context, mut stack) = trace_context();

    stack[0] = base + 0x20;
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    majiro3_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(0));
    assert_eq!(buffer.as_bytes(), &[0x81, 0x79, b'D']);

    map[0x40] = b'A';
    map[0x41] = 0;
    stack[0] = base + 0x40;
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    majiro3_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(1));
}

fn caller_range(
    base: usize,
    call_off: usize,
    slot_off: usize,
    sig_off: usize,
    textout: usize,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;
    bytes[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    bytes[slot_off..slot_off + 4].copy_from_slice(&(textout as u32).to_le_bytes());
    bytes[sig_off..sig_off + 4].copy_from_slice(&0x83ec8b55u32.to_le_bytes());
    bytes
}

#[test]
fn b1_discovers_new_majiro_when_the_match_starts_with_push_ebp() {
    let adapter = MajiroAdapter;
    let base = 0x100000usize;
    let textout = 0x7ff8_abc0usize;

    let bytes = caller_range(base, 0x2000, 0x3000, 0x1f00, textout);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(textout))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1f00);
    assert_eq!(candidates[0].config.name, "Majiro2");

    let candidates = adapter.discover_full(&input, None).candidates().to_vec();
    assert!(candidates.is_empty());
}

#[test]
fn b2_b3_b4_concatenate_when_b1_is_absent() {
    let adapter = MajiroAdapter;
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];
    bytes[0x20..0x28].copy_from_slice(MAJIRO3_SIGNATURE);
    bytes[(0x100 - 0x10)..0x100].fill(0xcc);
    bytes[0x130..0x130 + MAJIRO4_SIGNATURE.len()].copy_from_slice(MAJIRO4_SIGNATURE);
    bytes[0x200..0x200 + MAJIRO3_HOOK_SIGNATURE.len()].copy_from_slice(MAJIRO3_HOOK_SIGNATURE);
    let input = evidence(vec![executable(base, bytes)]);

    let candidates = adapter.discover_full(&input, None).candidates().to_vec();
    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert_eq!(names, vec!["majiro3", "majiro4", "Majiro3"]);
    assert_eq!(candidates[0].address, base + 0x20 + 8);

    assert_eq!(candidates[1].address, base + 0x100);
    assert_eq!(candidates[2].address, base + 0x200);
}
