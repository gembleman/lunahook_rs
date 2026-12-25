use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use std::sync::Mutex;

fn context_with_stack(stack: *mut usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

fn boundary_and_sig(bytes: &mut [u8], sig_offset: usize, sig: &[u8]) {
    bytes[sig_offset - 4..sig_offset].copy_from_slice(&[0xcc; 4]);
    bytes[sig_offset..sig_offset + sig.len()].copy_from_slice(sig);
}

fn place_near_call(bytes: &mut [u8], base: usize, call_offset: usize, target: usize) {
    bytes[call_offset] = 0xe8;
    let rel = (target as u32).wrapping_sub((base + call_offset + 5) as u32);
    bytes[call_offset + 1..call_offset + 5].copy_from_slice(&rel.to_le_bytes());
}

#[test]
fn detect_matches_gxp_file() {
    let gxp = DetectionEvidence::new(Architecture::X86, vec!["data.gxp"]);
    assert_eq!(GxpAdapter.detect(&gxp), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(GxpAdapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn gxp2_hooks_the_e8_call_with_utf16_data_indirect_fixed_split() {
    let base = 0x00400000usize;
    let sig = [
        0x0f, 0x5b, 0xc9, 0xf3, 0x0f, 0x11, 0x44, 0x24, 0x44, 0xf3, 0x0f, 0x11, 0x4c, 0x24, 0x48,
        0xe8,
    ];
    assert_eq!(sig.len(), 16);
    let mut bytes = vec![0x90; 0x100];
    bytes[0x20..0x20 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = GxpAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x20 + 15);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 0);
    assert_eq!(hp.index, 0);
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
    assert!(hp.flags.contains(HookType::FIXING_SPLIT));
}

#[test]
fn is_bad_text_rejects_ascii_edges_and_fullwidth_underscore() {
    assert!(is_bad_text(&[]));
    assert!(is_bad_text(&[b'a' as u16, 0x3042]));
    assert!(is_bad_text(&[0x3042, b'a' as u16]));
    assert!(is_bad_text(&[0x3042, 0xff3f, 0x3044]));
    assert!(!is_bad_text(&[0x3042, 0x3044]));
}

#[test]
fn embed_gxp1_discovers_call_site_matching_retaddr_check_and_skips_others() {
    const MATCHING_CALL: usize = 0x800;
    const OTHER_CALL: usize = 0x900;
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];

    let sig: [u8; 14] = [
        0xeb, 0x02, 0x8b, 0xc5, 0x8b, 0x54, 0x24, 0x18, 0x8d, 0x0c, 0x51, 0x8d, 0x1c, 0x3f,
    ];
    boundary_and_sig(&mut bytes, 0x100, &sig);
    let func_addr = base + 0x100;

    place_near_call(&mut bytes, base, MATCHING_CALL, func_addr);
    bytes[0x805..0x809].copy_from_slice(&[0x8a, 0x4c, 0x24, 0x0c]);

    place_near_call(&mut bytes, base, OTHER_CALL, func_addr);
    bytes[0x905..0x909].copy_from_slice(&[0x90, 0x90, 0x90, 0x90]);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = GxpAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + MATCHING_CALL);
    assert_eq!(candidates[0].config.name, "EmbedGXP");
    assert_eq!(candidates[1].address, base + 0x805);
    assert_eq!(candidates[1].config.name, "EmbedGXP");

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert_eq!(hp.line_separator_units, &[b'%' as u16, b'r' as u16][..]);
}

#[test]
fn embed_gxp2_discovers_call_site_matching_retaddr_check_and_skips_others() {
    const MATCHING_CALL: usize = 0x800;
    const OTHER_CALL: usize = 0x900;
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];

    let sig: [u8; 9] = [0x8d, 0x04, 0x3f, 0x50, 0x8d, 0x04, 0x4b, 0x50, 0x52];
    boundary_and_sig(&mut bytes, 0x100, &sig);
    let func_addr = base + 0x100;

    place_near_call(&mut bytes, base, MATCHING_CALL, func_addr);
    bytes[0x805..0x807].copy_from_slice(&[0x8a, 0x45]);

    place_near_call(&mut bytes, base, OTHER_CALL, func_addr);
    bytes[0x905..0x907].copy_from_slice(&[0x90, 0x90]);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = GxpAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + MATCHING_CALL);
    assert_eq!(candidates[0].config.name, "EmbedGXP2");
    assert_eq!(candidates[1].address, base + 0x805);
    assert_eq!(candidates[1].config.name, "EmbedGXP2");
}

#[test]
fn embed_gxp2_pattern_wins_over_embed_gxp1_when_both_present() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x2000];

    let sig1: [u8; 14] = [
        0xeb, 0x02, 0x8b, 0xc5, 0x8b, 0x54, 0x24, 0x18, 0x8d, 0x0c, 0x51, 0x8d, 0x1c, 0x3f,
    ];
    boundary_and_sig(&mut bytes, 0x100, &sig1);
    let func1 = base + 0x100;
    place_near_call(&mut bytes, base, 0x800, func1);
    bytes[0x805..0x809].copy_from_slice(&[0x8a, 0x4c, 0x24, 0x0c]);

    let sig2: [u8; 9] = [0x8d, 0x04, 0x3f, 0x50, 0x8d, 0x04, 0x4b, 0x50, 0x52];
    boundary_and_sig(&mut bytes, 0x1100, &sig2);
    let func2 = base + 0x1100;
    place_near_call(&mut bytes, base, 0x1800, func2);
    bytes[0x1805..0x1807].copy_from_slice(&[0x8a, 0x45]);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = GxpAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 2);
    assert!(candidates.iter().all(|c| c.config.name == "EmbedGXP2"));
}

static GXP_RESTORE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn make_short_text_union(units: &[u16]) -> Vec<u8> {
    let ptr_size = std::mem::size_of::<usize>();
    let mut object = vec![0u8; text_union_object_size()];
    for (index, unit) in units.iter().enumerate() {
        object[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    let count = units.len();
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

#[test]
fn embed_gxp2_before_writes_new_text_and_after_restores_original_bytes() {
    let _guard = GXP_RESTORE_TEST_LOCK.lock().unwrap();

    let mut object = make_short_text_union(&[0x3042, 0x3044]);
    let object_address = object.as_mut_ptr() as usize;
    let original = object.clone();

    let mut stack = [0usize; 1];
    stack[0] = object_address;
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    gxp2_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), original[0..4].to_vec());

    let translated_units: [u16; 2] = [0xd55c, 0xae00];
    let mut translated = Vec::new();
    for unit in translated_units {
        translated.extend_from_slice(&unit.to_le_bytes());
    }
    translated.extend_from_slice(&[0, 0]);
    let config = HookConfig::embed_gxp2_before();
    let write = gxp2_embed_callback(&config, &context, &translated).expect("embed op");
    apply_in_place_ops(&mut object, object_address, &write.ops);
    assert_ne!(object, original);

    gxp2_hook_after(
        &context,
        &HookParam::default(),
        &mut FilterBuffer::default(),
        &mut None,
    );
    assert_eq!(object, original);
}

#[test]
fn embed_gxp1_before_writes_new_text_and_after_restores_original_bytes() {
    let _guard = GXP_RESTORE_TEST_LOCK.lock().unwrap();

    let mut object = make_short_text_union(&[0x3042, 0x3044]);
    let object_address = object.as_mut_ptr() as usize;
    let original = object.clone();

    let mut stack = [0usize; 1];
    stack[0] = object_address.wrapping_sub(4);
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    gxp1_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), original[0..4].to_vec());

    let translated_units: [u16; 2] = [0xd55c, 0xae00];
    let mut translated = Vec::new();
    for unit in translated_units {
        translated.extend_from_slice(&unit.to_le_bytes());
    }
    translated.extend_from_slice(&[0, 0]);
    let config = HookConfig::embed_gxp1_before();
    let write = gxp1_embed_callback(&config, &context, &translated).expect("embed op");
    apply_in_place_ops(&mut object, object_address, &write.ops);
    assert_ne!(object, original);

    gxp1_hook_after(
        &context,
        &HookParam::default(),
        &mut FilterBuffer::default(),
        &mut None,
    );
    assert_eq!(object, original);
}

#[test]
fn embed_gxp_callback_returns_none_when_object_address_unreadable() {
    let _guard = GXP_RESTORE_TEST_LOCK.lock().unwrap();
    let mut stack = [0usize; 1];
    stack[0] = 4;
    let context = context_with_stack(stack.as_mut_ptr());
    let config = HookConfig::embed_gxp2_before();
    assert!(gxp2_embed_callback(&config, &context, b"a\0").is_none());
}
