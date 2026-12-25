use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_sys_ifl() {
    let adapter = SilkysVeryVeryOldAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["SYS50.ifl", "zzsys.ifl"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["data.ifl"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_old_strategy_resolves_enclosing() {
    let adapter = SilkysVeryVeryOldAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x500];

    for b in &mut bytes[0x0f0..0x100] {
        *b = 0xcc;
    }

    let sig = [
        0x8B, 0x40, 0x10, 0x03, 0x41, 0x14, 0x33, 0xC0, 0x8A, 0x02, 0x83, 0x40, 0x5C, 0x0F, 0x85,
        0x00, 0x00, 0x00, 0x00, 0x8B, 0x42, 0x08, 0x03, 0x43, 0x0C, 0x33, 0xC9, 0x8A, 0x50, 0x01,
        0x83, 0x41, 0x6E,
    ];
    bytes[0x160..0x160 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "SilkysX");
}

#[test]
fn discover_fob2_strategy_hooks_prologue_in_place() {
    let adapter = SilkysVeryVeryOldAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let sig = [
        0x53, 0x56, 0x8B, 0xF1, 0x8B, 0xDE, 0x8D, 0x4B, 0x01, 0x8D, 0xA4, 0x24, 0x00, 0x00, 0x00,
        0x00, 0x8A, 0x03, 0x43, 0x84, 0xC0, 0x75, 0x01, 0x2B, 0xD9, 0xB8, 0xA8, 0x00, 0x00, 0x00,
        0x3B, 0xD8, 0x68, 0xAC, 0x00, 0x00, 0x00,
    ];
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Ecx)
    );
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );
}

#[test]
fn normalize_replaces_reversed_kuromoji_marker() {
    let (result, newline_first) = normalize_silkysx_text(&[0x84, 0xa5, 0x84, 0xa7]);
    assert_eq!(result, vec![0x81, 0x5b, 0x81, 0x5b]);
    assert!(!newline_first);
}

#[test]
fn normalize_converts_escaped_newline_to_real_newline() {
    let (result, newline_first) = normalize_silkysx_text(b"a\\nb");
    assert_eq!(result, b"a\nb");
    assert!(!newline_first);
}

#[test]
fn normalize_collapses_multiple_newlines_to_first() {
    let (result, newline_first) = normalize_silkysx_text(b"name\\nline1\\nline2");
    assert_eq!(result, b"name\nline1line2");
    assert!(!newline_first);
}

#[test]
fn normalize_marks_newline_first_and_strips_it() {
    let (result, newline_first) = normalize_silkysx_text(b"\\nonly text");
    assert_eq!(result, b"only text");
    assert!(newline_first);
}

#[test]
fn normalize_clears_newline_first_when_absent() {
    let (result, newline_first) = normalize_silkysx_text(b"name\\ntext");
    assert_eq!(result, b"name\ntext");
    assert!(!newline_first);
}

#[test]
fn normalize_newline_first_is_false_for_empty_input() {
    let (result, newline_first) = normalize_silkysx_text(b"");
    assert!(result.is_empty());
    assert!(!newline_first);
}

static SILKYSX_NEWLINE_FIRST_TEST_GUARD: Mutex<()> = Mutex::new(());

#[test]
fn filter_replaces_marker_bytes_and_clears_flag_without_leading_newline() {
    let _guard = SILKYSX_NEWLINE_FIRST_TEST_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut buf = FilterBuffer::from_bytes(b"\x84\xa5\x84\xa7name\\ntext");
    silkysx_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"\x81\x5b\x81\x5bname\ntext");
    assert!(
        !*SILKYSX_NEWLINE_FIRST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    );
}

#[test]
fn filter_strips_leading_newline_and_sets_flag() {
    let _guard = SILKYSX_NEWLINE_FIRST_TEST_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut buf = FilterBuffer::from_bytes(b"\\nonly text");
    silkysx_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"only text");
    assert!(
        *SILKYSX_NEWLINE_FIRST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    );

    *SILKYSX_NEWLINE_FIRST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = false;
}

#[test]
fn embed_bytes_plain_translated_terminates_with_null() {
    let bytes = build_embed_bytes(b"translated\0", false);
    assert_eq!(bytes, b"translated\0");
}

#[test]
fn embed_bytes_trims_translated_at_first_null() {
    let bytes = build_embed_bytes(b"trans\0garbage", false);
    assert_eq!(bytes, b"trans\0");
}

#[test]
fn embed_bytes_prefixes_escaped_newline_when_flagged() {
    let bytes = build_embed_bytes(b"translated\0", true);
    assert_eq!(bytes, b"\\ntranslated\0");
}

#[test]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn embed_callback_writes_stack_slot_for_old_and_bird() {
    let _guard = SILKYSX_NEWLINE_FIRST_TEST_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *SILKYSX_NEWLINE_FIRST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = false;

    let mut slots = [0usize; 2];
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    let write = silkysx_embed_callback(
        &HookConfig::silkysveryveryold_old(),
        &context,
        b"translated\0",
    )
    .expect("embed result");
    let expected_slot = unsafe { slots.as_ptr().add(1) } as usize;
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"translated\0".to_vec(),
        }]
    );

    let write_bird = silkysx_embed_callback(
        &HookConfig::silkysveryveryold_bird(),
        &context,
        b"translated\0",
    )
    .expect("embed result");
    assert_eq!(
        write_bird.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"translated\0".to_vec(),
        }]
    );
}

#[test]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn embed_callback_writes_register_for_fob2() {
    let _guard = SILKYSX_NEWLINE_FIRST_TEST_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *SILKYSX_NEWLINE_FIRST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = false;

    let context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    let write = silkysx_embed_callback(
        &HookConfig::silkysveryveryold_fob2(),
        &context,
        b"translated\0",
    )
    .expect("embed result");
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Ecx,
            buffer: b"translated\0".to_vec(),
        }]
    );
}

#[test]
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn embed_callback_prefixes_escaped_newline_when_flagged() {
    let _guard = SILKYSX_NEWLINE_FIRST_TEST_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *SILKYSX_NEWLINE_FIRST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = true;

    let mut slots = [0usize; 2];
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    let write = silkysx_embed_callback(
        &HookConfig::silkysveryveryold_old(),
        &context,
        b"translated\0",
    )
    .expect("embed result");
    let expected_slot = unsafe { slots.as_ptr().add(1) } as usize;
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"\\ntranslated\0".to_vec(),
        }]
    );

    *SILKYSX_NEWLINE_FIRST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = false;
}

#[test]
fn old_fob2_bird_keep_generic_after_new_write_back() {
    for config in [
        HookConfig::silkysveryveryold_old(),
        HookConfig::silkysveryveryold_fob2(),
        HookConfig::silkysveryveryold_bird(),
    ] {
        assert!(config.hook_type.contains(HookType::EMBED_AFTER_NEW));
        assert!(config.filter.is_none());
    }
}

#[test]
fn old2_config_uses_custom_filter_without_after_new() {
    let config = HookConfig::silkysveryveryold_old2();
    assert_eq!(config.name, "SilkysX");
    assert!(config.hook_type.contains(HookType::EMBED_ABLE));
    assert!(!config.hook_type.contains(HookType::EMBED_AFTER_NEW));
    assert!(config.filter.is_some());
    assert_eq!(
        config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
}

#[test]
fn discover_old2_strategy_resolves_call_target() {
    let adapter = SilkysVeryVeryOldAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x100];

    let anchor = [0x66, 0x81, 0x3c, 0x55, 0x04, 0x21, 0x45, 0x00, 0x73, 0x74];
    bytes[0x10..0x10 + anchor.len()].copy_from_slice(&anchor);

    let mut call_sig = vec![0x90u8; 25];
    call_sig[0] = 0x33;
    call_sig[2] = 0x66;
    call_sig[3] = 0x8b;
    call_sig[10] = 0x03;
    call_sig[12] = 0x8d;
    call_sig[20] = 0xe8;
    call_sig[21..25].copy_from_slice(&0x2b7u32.to_le_bytes());
    bytes[0x30..0x30 + call_sig.len()].copy_from_slice(&call_sig);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = strategy_old2(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x300);
    assert_eq!(candidates[0].config.name, "SilkysX");
    assert!(
        !candidates[0]
            .config
            .hook_type
            .contains(HookType::EMBED_AFTER_NEW)
    );

    let res_full = adapter.discover(&input);
    let full_candidates = res_full.candidates();
    assert_eq!(full_candidates.len(), 1);
    assert_eq!(full_candidates[0].address, base + 0x300);
}
