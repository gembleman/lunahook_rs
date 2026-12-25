use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn context_with_stack(stack: *mut usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

#[test]
fn detect_matches_taskforce2_exe() {
    let adapter = Taskforce2Adapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Taskforce2.exe"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn scan_process_name_matches_basename_and_8dot3_prefix() {
    let adapter = Taskforce2Adapter;
    let range = ScanRange::new(0x400000, [0x90], true).unwrap();
    for name in [
        r"C:\sample\TaskForce2-player.exe",
        r"C:\sample\TASKFO~1.EXE",
    ] {
        let input = ScanEvidence::new(Architecture::X86, [range.clone()]).with_process_name(name);
        assert_eq!(
            adapter.detect_with_scan(&input),
            Some(DetectionResult::Match)
        );
    }
    for name in [r"C:\taskforce2\game.exe", r"C:\sample\taskfoX.exe"] {
        let input = ScanEvidence::new(Architecture::X86, [range.clone()]).with_process_name(name);
        assert_eq!(adapter.detect_with_scan(&input), None);
    }
    let file = DetectionEvidence::new(Architecture::X86, ["Taskforce2.exe"]);
    assert_eq!(adapter.detect(&file), DetectionResult::Match);
}

#[test]
fn discover_t1_offsets_into_cmp_edi_ebx_on_ecx() {
    let adapter = Taskforce2Adapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let sig = [
        0x88, 0x02, 0x42, 0x46, 0x3A, 0xC3, 0x74, 0x03, 0x4F, 0x75, 0xF3, 0x3B, 0xFB,
    ];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10a);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Ecx)
    );
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn discover_t2_sets_split_to_eax() {
    let adapter = Taskforce2Adapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x200..0x208].copy_from_slice(&[0x8A, 0x07, 0x89, 0x7D, 0x04, 0x84, 0xC0, 0x0F]);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200);
    let split = candidates[0].config.split.expect("split present");
    assert_eq!(split.source, ExtractionSource::Register(Register::Eax));
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Edi)
    );
}

#[test]
fn discover_embed_taskforce_offsets_to_call_opcode() {
    let adapter = Taskforce2Adapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let sig = [
        0x8D, 0xBE, 0xA8, 0x02, 0x00, 0x00, 0x68, 0x00, 0x10, 0x00, 0x00, 0x57, 0xE8,
    ];
    bytes[0x300..0x300 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    let embed = candidates
        .iter()
        .find(|c| c.config.name == "EmbedTaskforce")
        .expect("EmbedTaskforce candidate");
    assert_eq!(embed.address, base + 0x300 + 12);
    assert!(embed.config.hook_type.contains(HookType::EMBED_ABLE));
    assert!(embed.config.hook_type.contains(HookType::EMBED_DYNA_SJIS));
    assert!(embed.config.hook_type.contains(HookType::NO_CONTEXT));
    assert!(embed.config.text_fun.is_some());
}

#[test]
fn taskforce2_embed_text_fun_sets_buffer_and_other_role() {
    let text = b"hello\0";
    let mut slots = [0usize; 13];
    slots[CAPACITY_STACK_SLOT] = 0x1000;
    slots[SOURCE_TEXT_STACK_SLOT] = text.as_ptr() as usize;
    slots[SCENARIO_TEXT_STACK_SLOT] = 0;
    let context = context_with_stack(slots.as_mut_ptr());

    let mut buffer = FilterBuffer::from_bytes(b"");
    let mut split: Option<usize> = None;
    taskforce2_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hello");
    assert_eq!(split, Some(3));
}

#[test]
fn taskforce2_embed_text_fun_sets_scenario_role_when_matches_slot12() {
    let text = b"hello\0";
    let mut slots = [0usize; 13];
    slots[CAPACITY_STACK_SLOT] = 0x1000;
    slots[SOURCE_TEXT_STACK_SLOT] = text.as_ptr() as usize;
    slots[SCENARIO_TEXT_STACK_SLOT] = text.as_ptr() as usize;
    let context = context_with_stack(slots.as_mut_ptr());

    let mut buffer = FilterBuffer::from_bytes(b"");
    let mut split: Option<usize> = None;
    taskforce2_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hello");
    assert_eq!(split, Some(1));
}

#[test]
fn taskforce2_embed_text_fun_skips_when_capacity_not_positive() {
    let text = b"hello\0";
    let mut slots = [0usize; 13];
    slots[CAPACITY_STACK_SLOT] = 0;
    slots[SOURCE_TEXT_STACK_SLOT] = text.as_ptr() as usize;
    let context = context_with_stack(slots.as_mut_ptr());

    let mut buffer = FilterBuffer::from_bytes(b"sentinel");
    let mut split: Option<usize> = None;
    taskforce2_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"sentinel");
    assert_eq!(split, None);
}

#[test]
fn taskforce2_embed_text_fun_skips_when_text_is_empty() {
    let text = b"\0";
    let mut slots = [0usize; 13];
    slots[CAPACITY_STACK_SLOT] = 0x1000;
    slots[SOURCE_TEXT_STACK_SLOT] = text.as_ptr() as usize;
    let context = context_with_stack(slots.as_mut_ptr());

    let mut buffer = FilterBuffer::from_bytes(b"sentinel");
    let mut split: Option<usize> = None;
    taskforce2_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"sentinel");
    assert_eq!(split, None);
}

#[test]
fn taskforce2_embed_callback_writes_translated_text_when_under_capacity() {
    let mut slots = [0usize; 3];
    slots[CAPACITY_STACK_SLOT] = 0x1000;
    let context = context_with_stack(slots.as_mut_ptr());

    let write =
        taskforce2_embed_callback(&HookConfig::embed_taskforce(), &context, b"translated\0")
            .expect("embed result");
    let expected_slot = slots.as_ptr() as usize + 2 * std::mem::size_of::<usize>();
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"translated\0".to_vec(),
        }]
    );
}

#[test]
fn taskforce2_embed_callback_truncates_to_capacity_minus_one() {
    let mut slots = [0usize; 3];
    slots[CAPACITY_STACK_SLOT] = 4;
    let context = context_with_stack(slots.as_mut_ptr());

    let write = taskforce2_embed_callback(&HookConfig::embed_taskforce(), &context, b"abcdef\0")
        .expect("embed result");
    let expected_slot = slots.as_ptr() as usize + 2 * std::mem::size_of::<usize>();
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"abc\0".to_vec(),
        }]
    );
}

#[test]
fn taskforce2_embed_callback_returns_none_when_stack_is_null() {
    let context = context_with_stack(std::ptr::null_mut());
    assert!(
        taskforce2_embed_callback(&HookConfig::embed_taskforce(), &context, b"translated\0")
            .is_none()
    );
}
