use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use std::sync::Mutex;

#[test]
fn detect_matches_pac_glob() {
    let adapter = LunaSoftAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Pac\\x.pac"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["Pac\\x.dat"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_thunk_at_plus_two() {
    let adapter = LunaSoftAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out =
        adapter.discover_with_export(&ScanEvidence::new(Architecture::X86, vec![range]), None);
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100 + 2);
            assert_eq!(candidates[0].config.name, "LunaSoft");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_falls_back_to_xxkata_export() {
    let adapter = LunaSoftAdapter;

    let bytes = vec![0x41; 0x100];
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        Some(0x7c0_1234),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x7c0_1234);
            assert_eq!(candidates[0].config.name, "XXkata");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_nomatch_without_export_or_signature() {
    let adapter = LunaSoftAdapter;
    let bytes = vec![0x41; 0x100];
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out =
        adapter.discover_with_export(&ScanEvidence::new(Architecture::X86, vec![range]), None);
    assert_eq!(out, DiscoveryResult::NoMatch);
}

fn place_aligned_pattern(bytes: &mut [u8], aligned_offset: usize, pattern: &str) {
    let sig = crate::discovery::BytePattern::must_parse(pattern)
        .bytes()
        .to_vec();
    bytes[aligned_offset - 4..aligned_offset].fill(0xcc);
    bytes[aligned_offset..aligned_offset + sig.len()].copy_from_slice(&sig);
}

#[test]
fn scenario_hook_requires_both_addresses() {
    let mut bytes = vec![0x41; 0x400];
    place_aligned_pattern(&mut bytes, 0x200, SCENARIO_BYTES1);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert!(LunaSoftAdapter::scenario_hook(&input).is_empty());

    let mut bytes2 = vec![0x41; 0x400];
    place_aligned_pattern(&mut bytes2, 0x300, SCENARIO_BYTES2);
    let range2 = ScanRange::new(0x10000, bytes2, true).unwrap();
    let input2 = ScanEvidence::new(Architecture::X86, vec![range2]);
    assert!(LunaSoftAdapter::scenario_hook(&input2).is_empty());
}

#[test]
fn scenario_hook_installs_same_config_at_both_addresses() {
    let mut bytes = vec![0x41; 0x400];
    place_aligned_pattern(&mut bytes, 0x200, SCENARIO_BYTES1);
    place_aligned_pattern(&mut bytes, 0x300, SCENARIO_BYTES2);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let candidates = LunaSoftAdapter::scenario_hook(&input);
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, 0x10000 + 0x200);
    assert_eq!(candidates[1].address, 0x10000 + 0x300);
    for candidate in &candidates {
        assert_eq!(candidate.config.name, "EMBEDLUNA");
        assert!(candidate.config.hook_type.contains(HookType::EMBED_ABLE));
        assert!(
            candidate
                .config
                .hook_type
                .contains(HookType::EMBED_DYNA_SJIS)
        );
        assert!(candidate.config.hook_type.contains(HookType::NO_CONTEXT));
    }
}

#[test]
fn discover_with_export_appends_embed_regardless_of_lunasoft_hit() {
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    place_aligned_pattern(&mut bytes, 0x200, SCENARIO_BYTES1);
    place_aligned_pattern(&mut bytes, 0x300, SCENARIO_BYTES2);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = LunaSoftAdapter
        .discover_with_export(&ScanEvidence::new(Architecture::X86, vec![range]), None);
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 3);
            assert_eq!(candidates[0].config.name, "LunaSoft");
            assert_eq!(candidates[1].config.name, "EMBEDLUNA");
            assert_eq!(candidates[2].config.name, "EMBEDLUNA");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

static SCENARIO_STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn reset_scenario_cache() {
    SCENARIO_CACHE.lock().unwrap().clear();
}

#[test]
fn scenario_cache_evicts_oldest_beyond_capacity_and_exists_does_not_reorder() {
    let _guard = SCENARIO_STATE_TEST_LOCK.lock().unwrap();
    reset_scenario_cache();

    for i in 0..SCENARIO_CACHE_CAPACITY {
        scenario_cache_put(vec![i as u8, (i >> 8) as u8]);
    }
    assert!(scenario_cache_contains(&[0, 0]));
    assert!(scenario_cache_contains(&[
        (SCENARIO_CACHE_CAPACITY - 1) as u8,
        0
    ]));

    scenario_cache_put(vec![0xff, 0xff]);
    assert!(!scenario_cache_contains(&[0, 0]));
    assert!(scenario_cache_contains(&[0xff, 0xff]));
    assert!(scenario_cache_contains(&[1, 0]));
}

fn context_with_stack(stack: *mut usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

#[test]
fn text_fun_fills_buffer_and_marks_scenario_role_on_matching_retaddr() {
    let _guard = SCENARIO_STATE_TEST_LOCK.lock().unwrap();
    reset_scenario_cache();

    let mut retbuf: [u8; 4] = [0x8b, 0x45, 0x10, 0x50];
    let retaddr = retbuf.as_mut_ptr() as usize;
    let text = b"\x82\xa0\x82\xa2\0";

    let mut stack = [retaddr, text.as_ptr() as usize];
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    lunasoft_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), &text[..4]);
    assert_eq!(split, Some(SCENARIO_ROLE_SCENARIO));
}

#[test]
fn text_fun_marks_other_role_on_non_matching_retaddr() {
    let _guard = SCENARIO_STATE_TEST_LOCK.lock().unwrap();
    reset_scenario_cache();

    let mut retbuf = [0u8; 4];
    let retaddr = retbuf.as_mut_ptr() as usize;
    let text = b"\x82\xa0\x82\xa2\0";

    let mut stack = [retaddr, text.as_ptr() as usize];
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    lunasoft_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), &text[..4]);
    assert_eq!(split, Some(SCENARIO_ROLE_OTHER));
}

#[test]
fn text_fun_skips_null_and_empty_text() {
    let _guard = SCENARIO_STATE_TEST_LOCK.lock().unwrap();
    reset_scenario_cache();

    let mut retbuf = [0u8; 4];
    let retaddr = retbuf.as_mut_ptr() as usize;

    let mut stack1 = [retaddr, 0usize];
    let context1 = context_with_stack(stack1.as_mut_ptr());
    let mut buffer1 = FilterBuffer::default();
    lunasoft_embed_text_fun(&context1, &HookParam::default(), &mut buffer1, &mut None);
    assert!(buffer1.is_empty());

    let empty = b"\0";
    let mut stack2 = [retaddr, empty.as_ptr() as usize];
    let context2 = context_with_stack(stack2.as_mut_ptr());
    let mut buffer2 = FilterBuffer::default();
    lunasoft_embed_text_fun(&context2, &HookParam::default(), &mut buffer2, &mut None);
    assert!(buffer2.is_empty());
}

#[test]
fn text_fun_skips_cached_text() {
    let _guard = SCENARIO_STATE_TEST_LOCK.lock().unwrap();
    reset_scenario_cache();

    let mut retbuf = [0u8; 4];
    let retaddr = retbuf.as_mut_ptr() as usize;
    let text = b"\x82\xa0\x82\xa2\0";

    scenario_cache_put(text[..4].to_vec());

    let mut stack = [retaddr, text.as_ptr() as usize];
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    lunasoft_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut None);
    assert!(buffer.is_empty());
}

#[test]
fn embed_callback_writes_pointer_to_arg1_slot_and_fills_cache() {
    let _guard = SCENARIO_STATE_TEST_LOCK.lock().unwrap();
    reset_scenario_cache();

    let mut stack = [0usize; 2];
    let context = context_with_stack(stack.as_mut_ptr());
    let translated = b"hello\0garbage";
    let config = HookConfig::embed_lunasoft();

    let write = lunasoft_embed_callback(&config, &context, translated).expect("write");
    assert_eq!(write.ops.len(), 1);
    let slot_address = context.stack_slot_address(1).unwrap();
    match &write.ops[0] {
        EmbedOp::PointerToMemory {
            slot_address: op_addr,
            buffer,
        } => {
            assert_eq!(*op_addr, slot_address);
            assert_eq!(buffer, b"hello\0");
        }
        other => panic!("expected PointerToMemory, got {other:?}"),
    }

    assert!(scenario_cache_contains(b"hello"));
}

#[test]
fn embed_callback_always_writes_even_when_translation_equals_cached_value() {
    let _guard = SCENARIO_STATE_TEST_LOCK.lock().unwrap();
    reset_scenario_cache();
    scenario_cache_put(b"hello".to_vec());

    let mut stack = [0usize; 2];
    let context = context_with_stack(stack.as_mut_ptr());
    let config = HookConfig::embed_lunasoft();

    let write = lunasoft_embed_callback(&config, &context, b"hello").expect("write");
    assert_eq!(write.ops.len(), 1);
}
