use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::HookParam;
use std::sync::Mutex;

#[test]
fn detect_matches_silkys_and_silkys_old() {
    let input_silkys =
        DetectionEvidence::new(Architecture::X86, ["data.arc", "effect.arc", "Script.arc"]);
    assert_eq!(SilkysAdapter.detect(&input_silkys), DetectionResult::Match);

    let input_old = DetectionEvidence::new(
        Architecture::X86,
        [
            "bgm.AWF",
            "effect.AWF",
            "gcc.ARC",
            "mes.ARC",
            "sequence.ARC",
        ],
    );
    assert_eq!(SilkysOldAdapter.detect(&input_old), DetectionResult::Match);
}

#[test]
fn discover_silkys_matches_sig1() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    bytes[0xfc..0x100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);

    let sig1 = [0x66, 0x89, 0x45, 0xf9, 0x39, 0x47, 0x14];
    bytes[0x160..0x160 + sig1.len()].copy_from_slice(&sig1);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = SilkysAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.flags, HookType::USING_STRING | HookType::NO_CONTEXT);
}

#[test]
fn discover_silkys_matches_sig2_with_reverse_scan() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    let rev_sig = [0x8b, 0x4d, 0xf4, 0x8b, 0x3c, 0x8f, 0x03, 0x38];
    bytes[0x120..0x120 + rev_sig.len()].copy_from_slice(&rev_sig);

    let fwd_sig = [
        0xc7, 0x45, 0x10, 0x00, 0x01, 0x00, 0x00, 0xc7, 0x45, 0x14, 0x14, 0x20, 0x00, 0x00,
    ];
    bytes[0x180..0x180 + fwd_sig.len()].copy_from_slice(&fwd_sig);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = SilkysAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x120 + 7);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Edi.reg_offset());
    assert_eq!(
        hp.flags,
        HookType::CODEC_UTF16 | HookType::USING_STRING | HookType::NO_CONTEXT
    );
}

#[test]
fn silkys_text_fun_rejects_an_unreadable_object() {
    if std::env::var_os("LUNAHOOK_SILKYS_INVALID_CHILD").is_some() {
        let mut stack = [0usize; 3];
        stack[1] = 1;
        let mut context: HookContext = unsafe { std::mem::zeroed() };
        context.stack = stack.as_mut_ptr();
        let mut buffer = FilterBuffer::new();
        silkys_text_fun(&context, &HookParam::default(), &mut buffer, &mut None);
        return;
    }

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .env("LUNAHOOK_SILKYS_INVALID_CHILD", "1")
        .args([
            "--exact",
            "engine::silkys::tests::silkys_text_fun_rejects_an_unreadable_object",
            "--nocapture",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "invalid object crashed child: {status}");
}

#[test]
fn silkys_short_text_fallback_is_limited_to_sixteen_bytes() {
    let mut object = vec![0u8; 64];
    object[0x14..0x18].copy_from_slice(&(32i32).to_le_bytes());
    object[0x18..0x20].fill(b'A');
    let mut stack = [0usize; 3];
    stack[1] = object.as_mut_ptr() as usize;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    silkys_text_fun(&context, &HookParam::default(), &mut buffer, &mut None);
    assert_eq!(buffer.len(), 16);
}

#[test]
fn silkys_unreadable_long_pointer_uses_short_text_fallback() {
    let mut object = vec![0u8; 64];
    object[4..8].copy_from_slice(&1u32.to_le_bytes());
    object[0x14..0x18].copy_from_slice(&(32i32).to_le_bytes());
    let mut stack = [0usize; 3];
    stack[1] = object.as_mut_ptr() as usize;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    silkys_text_fun(&context, &HookParam::default(), &mut buffer, &mut None);
    assert_eq!(buffer.len(), 16);
    assert_eq!(&buffer.as_bytes()[..4], &1u32.to_le_bytes());
}

#[test]
fn silkys_negative_length_is_ignored() {
    if std::env::var_os("LUNAHOOK_SILKYS_NEGATIVE_CHILD").is_some() {
        let mut object = vec![0u8; 64];
        object[4..8].copy_from_slice(&1u32.to_le_bytes());
        object[0x14..0x18].copy_from_slice(&(-1i32).to_le_bytes());
        let mut stack = [0usize; 3];
        stack[1] = object.as_mut_ptr() as usize;
        let mut context: HookContext = unsafe { std::mem::zeroed() };
        context.stack = stack.as_mut_ptr();
        let mut buffer = FilterBuffer::new();
        silkys_text_fun(&context, &HookParam::default(), &mut buffer, &mut None);
        assert!(buffer.is_empty());
        return;
    }

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .env("LUNAHOOK_SILKYS_NEGATIVE_CHILD", "1")
        .args([
            "--exact",
            "engine::silkys::tests::silkys_negative_length_is_ignored",
            "--nocapture",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "negative length crashed child: {status}");
}

fn place_near_call(bytes: &mut [u8], base: usize, call_offset: usize, target: usize) {
    bytes[call_offset] = 0xe8;
    let rel = (target as u32).wrapping_sub((base + call_offset + 5) as u32);
    bytes[call_offset + 1..call_offset + 5].copy_from_slice(&rel.to_le_bytes());
}

#[test]
fn discover_silkys_sig1_also_hooks_near_call_sites_with_embed_pair() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    bytes[0xfc..0x100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    let sig1 = [0x66, 0x89, 0x45, 0xf9, 0x39, 0x47, 0x14];
    bytes[0x160..0x160 + sig1.len()].copy_from_slice(&sig1);
    let func_addr = base + 0x100;

    place_near_call(&mut bytes, base, 0x300, func_addr);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = SilkysAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 3);

    assert_eq!(candidates[0].address, func_addr);
    assert_eq!(candidates[0].config.name, "SilkysPlus");

    assert_eq!(candidates[1].address, base + 0x300);
    assert_eq!(candidates[1].config.name, "EmbedSilkys");
    let hp_a = candidates[1]
        .config
        .hook_param(candidates[1].address)
        .unwrap();
    assert!(hp_a.flags.contains(HookType::EMBED_ABLE));
    assert!(hp_a.flags.contains(HookType::USING_STRING));
    assert!(hp_a.flags.contains(HookType::NO_CONTEXT));
    assert!(hp_a.flags.contains(HookType::EMBED_DYNA_SJIS));

    assert_eq!(candidates[2].address, base + 0x300 + 5);
    assert_eq!(candidates[2].config.name, "EmbedSilkys");
    let hp_b = candidates[2]
        .config
        .hook_param(candidates[2].address)
        .unwrap();
    assert_eq!(hp_b.flags, HookType::empty());
}

#[test]
fn discover_silkys_sig1_without_near_call_has_only_base_hook() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];
    bytes[0xfc..0x100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    let sig1 = [0x66, 0x89, 0x45, 0xf9, 0x39, 0x47, 0x14];
    bytes[0x160..0x160 + sig1.len()].copy_from_slice(&sig1);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = SilkysAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "SilkysPlus");
}

fn context_with_stack(stack: *mut usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

fn make_short_text_union_a(content: &[u8]) -> Vec<u8> {
    let ptr_size = std::mem::size_of::<usize>();
    let mut object = vec![0u8; text_union_object_size()];
    object[..content.len()].copy_from_slice(content);
    let count = content.len();
    object[0x10..0x10 + ptr_size].copy_from_slice(&count.to_ne_bytes());
    object[0x10 + ptr_size..0x10 + 2 * ptr_size].copy_from_slice(&count.to_ne_bytes());
    object
}

fn apply_in_place_ops(object: &mut [u8], object_address: usize, ops: &[EmbedOp]) {
    for op in ops {
        let EmbedOp::InPlace { address, bytes } = op else {
            panic!("expected in-place op for a short translated text, got {op:?}");
        };
        let idx = address - object_address;
        object[idx..idx + bytes.len()].copy_from_slice(bytes);
    }
}

static SILKYS_RESTORE_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn embed_silkys_before_writes_new_text_and_after_restores_original_bytes() {
    let _guard = SILKYS_RESTORE_TEST_LOCK.lock().unwrap();

    let mut object = make_short_text_union_a(b"hi");
    let object_address = object.as_mut_ptr() as usize;
    let original = object.clone();

    let mut stack = [0usize; 2];
    stack[0] = object_address.wrapping_sub(TEXT_UNION_OFFSET);
    stack[1] = 0;
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    silkys_embed_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hi");
    assert_eq!(split, Some(1));

    let config = HookConfig::embed_silkys_before();
    let write = silkys_embed_callback(&config, &context, b"bye\0").expect("embed op");
    apply_in_place_ops(&mut object, object_address, &write.ops);
    assert_ne!(object, original);

    silkys_embed_hook_after(
        &context,
        &HookParam::default(),
        &mut FilterBuffer::default(),
        &mut None,
    );
    assert_eq!(object, original);
}

#[test]
fn embed_silkys_before_reports_name_role_when_arg2_is_nonzero() {
    let _guard = SILKYS_RESTORE_TEST_LOCK.lock().unwrap();

    let mut object = make_short_text_union_a(b"na");
    let object_address = object.as_mut_ptr() as usize;

    let mut stack = [0usize; 2];
    stack[0] = object_address.wrapping_sub(TEXT_UNION_OFFSET);
    stack[1] = 1;
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    silkys_embed_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"na");
    assert_eq!(split, Some(2));
}

#[test]
fn embed_silkys_before_rejects_invalid_object() {
    let mut object = make_short_text_union_a(b"");
    let object_address = object.as_mut_ptr() as usize;

    let mut stack = [0usize; 2];
    stack[0] = object_address.wrapping_sub(TEXT_UNION_OFFSET);
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    silkys_embed_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.is_empty());
    assert_eq!(split, None);
}

#[test]
fn embed_silkys_callback_returns_none_when_object_address_unreadable() {
    let _guard = SILKYS_RESTORE_TEST_LOCK.lock().unwrap();
    let mut stack = [0usize; 2];
    stack[0] = 0;
    let context = context_with_stack(stack.as_mut_ptr());
    let config = HookConfig::embed_silkys_before();
    assert!(silkys_embed_callback(&config, &context, b"a\0").is_none());
}
