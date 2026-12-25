use super::*;
#[cfg(target_arch = "x86")]
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use std::sync::Mutex;

#[test]
fn detect_requires_alice_start_ini() {
    let adapter = System4xAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["AliceStart.ini"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["Alice.ini"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn system42_hook_edx_esp_split() {
    let adapter = System4xAdapter;
    let out = adapter.discover_42(&ScanEvidence::new(
        Architecture::X86,
        vec![sig_range(SYS42_SIG, 0x100)],
    ));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10100);
            assert_eq!(candidates[0].config.name, "System42");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -16);
            assert_eq!(param.split, -24);
            assert!(param.flags.contains(HookType::USING_SPLIT));
            assert!(param.filter_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn system43_short_circuits_to_old_and_evenicle() {
    let adapter = System4xAdapter;

    let old = adapter.discover_43(&ScanEvidence::new(
        Architecture::X86,
        vec![sig_range(SYS43OLD_SIG, 0x100)],
    ));
    match old {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].config.name, "System43");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::EMBED_ABLE));
        }
        other => panic!("expected System43old, got {other:?}"),
    }

    let ev = adapter.discover_evenicle(&ScanEvidence::new(
        Architecture::X86,
        vec![sig_range(EVENICLE_SIG, 0x100)],
    ));
    match ev {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10114);
            assert_eq!(candidates[0].config.name, "Evenicle");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -8);
        }
        other => panic!("expected Evenicle, got {other:?}"),
    }
}

#[test]
fn system43a_offset_and_filter() {
    let adapter = System4xAdapter;
    let out = adapter.discover_43(&ScanEvidence::new(
        Architecture::X86,
        vec![sig_range(SYS43A_SIG, 0x200)],
    ));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10210);
            assert_eq!(candidates[0].config.name, "System43new");
        }
        other => panic!("expected System43a, got {other:?}"),
    }

    let mut buffer = FilterBuffer::from_bytes(b"a\nb${x}y");
    system43a_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"a by");
}

fn sig_range(sig: &str, at: usize) -> ScanRange {
    let mut bytes = vec![0x41; 0x400];
    let pat = crate::discovery::BytePattern::must_parse(sig)
        .bytes()
        .to_vec();
    bytes[at..at + pat.len()].copy_from_slice(&pat);
    ScanRange::new(0x10000, bytes, true).unwrap()
}

fn place_near_call(bytes: &mut [u8], base: usize, call_offset: usize, target: usize) {
    bytes[call_offset] = 0xe8;
    let rel = (target as u32).wrapping_sub((base + call_offset + 5) as u32);
    bytes[call_offset + 1..call_offset + 5].copy_from_slice(&rel.to_le_bytes());
}

fn place_system44_sig(bytes: &mut [u8], at: usize) {
    let pat = crate::discovery::BytePattern::must_parse(SIG_EMBED_SYSTEM44)
        .bytes()
        .to_vec();
    bytes[at..at + pat.len()].copy_from_slice(&pat);
}

fn place_sys43a_sig(bytes: &mut [u8], at: usize) {
    let pat = crate::discovery::BytePattern::must_parse(SYS43A_SIG)
        .bytes()
        .to_vec();
    bytes[at..at + pat.len()].copy_from_slice(&pat);
}

fn place_system44_matching_call(bytes: &mut [u8], base: usize, func_at: usize, call_offset: usize) {
    place_system44_sig(bytes, func_at);
    let func_addr = base + func_at;
    place_near_call(bytes, base, call_offset, func_addr);
    bytes[call_offset + 5..call_offset + 7].copy_from_slice(&[0x84, 0xc0]);
}

#[test]
fn discover_returns_both_system44_and_system43_candidates_when_both_match() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    place_system44_matching_call(&mut bytes, base, 0x100, 0x800);
    place_sys43a_sig(&mut bytes, 0x900);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = System4xAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 3);
    assert!(
        candidates[0..2]
            .iter()
            .all(|c| c.config.name == "EmbedSysmtem44")
    );
    assert_eq!(candidates[2].config.name, "System43new");
    assert_eq!(candidates[2].address, base + 0x900 + SYS43A_OFFSET as usize);
}

#[test]
fn discover_returns_only_system44_candidates_when_only_it_matches() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    place_system44_matching_call(&mut bytes, base, 0x100, 0x800);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = System4xAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 2);
    assert!(candidates.iter().all(|c| c.config.name == "EmbedSysmtem44"));
}

#[test]
fn discover_returns_only_system43_candidates_when_only_it_matches() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    place_sys43a_sig(&mut bytes, 0x900);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = System4xAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "System43new");
    assert_eq!(candidates[0].address, base + 0x900 + SYS43A_OFFSET as usize);
}

#[test]
fn discover_falls_back_to_evenicle_when_neither_system44_nor_system43_matches() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    let pat = crate::discovery::BytePattern::must_parse(EVENICLE_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + pat.len()].copy_from_slice(&pat);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = System4xAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Evenicle");
    assert_eq!(
        candidates[0].address,
        base + 0x100 + EVENICLE_OFFSET as usize
    );
}

#[test]
fn embed_system44_installs_before_after_pair_for_every_near_call_when_one_matches_c084() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    place_system44_sig(&mut bytes, 0x100);
    let func_addr = base + 0x100;

    place_near_call(&mut bytes, base, 0x800, func_addr);
    bytes[0x805..0x807].copy_from_slice(&[0x84, 0xc0]);

    place_near_call(&mut bytes, base, 0x900, func_addr);
    bytes[0x905..0x907].copy_from_slice(&[0x90, 0x90]);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = System4xAdapter.discover_system44(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 4);
    assert_eq!(candidates[0].address, base + 0x800);
    assert_eq!(candidates[1].address, base + 0x805);
    assert_eq!(candidates[2].address, base + 0x900);
    assert_eq!(candidates[3].address, base + 0x905);
    assert!(candidates.iter().all(|c| c.config.name == "EmbedSysmtem44"));

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::EMBED_DYNA_SJIS));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.flags.contains(HookType::USING_STRING));

    let hp_after = candidates[1]
        .config
        .hook_param(candidates[1].address)
        .unwrap();
    assert!(hp_after.flags.contains(HookType::EMBED_ABLE));
}

#[test]
fn embed_system44_returns_no_match_when_no_call_site_hits_c084() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    place_system44_sig(&mut bytes, 0x100);
    let func_addr = base + 0x100;

    place_near_call(&mut bytes, base, 0x800, func_addr);
    bytes[0x805..0x807].copy_from_slice(&[0x90, 0x90]);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = System4xAdapter.discover_system44(&input);
    assert_eq!(res, DiscoveryResult::NoMatch);
}

fn context_with_stack(stack: *mut usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

#[cfg(target_arch = "x86")]
fn make_system44_arg(text: &[u8], size: i32, capacity: i32, split: u32) -> (Vec<u8>, Vec<u8>) {
    let mut text_storage = text.to_vec();
    text_storage.push(0);
    let text_ptr = text_storage.as_ptr() as u32;

    let mut object = vec![0u8; SYSTEM44_ARG_SIZE];
    object[SYSTEM44_TEXT_OFFSET..SYSTEM44_TEXT_OFFSET + 4].copy_from_slice(&text_ptr.to_le_bytes());
    object[SYSTEM44_SIZE_OFFSET..SYSTEM44_SIZE_OFFSET + 4].copy_from_slice(&size.to_le_bytes());
    object[SYSTEM44_CAPACITY_OFFSET..SYSTEM44_CAPACITY_OFFSET + 4]
        .copy_from_slice(&capacity.to_le_bytes());
    object[20..24].copy_from_slice(&split.to_le_bytes());
    (object, text_storage)
}

static SYSTEM44_STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(target_arch = "x86")]
fn reset_system44_state() {
    SYSTEM44_SEEN_HASHES.lock().unwrap().clear();
}

#[test]
#[cfg(target_arch = "x86")]
fn embed_system44_before_writes_new_text_and_after_restores_original_bytes() {
    let _guard = SYSTEM44_STATE_TEST_LOCK.lock().unwrap();
    reset_system44_state();

    let (mut object, _text_storage) = make_system44_arg(&[0x82, 0xa0, 0x82, 0xa2], 5, 5, 0);
    let object_address = object.as_mut_ptr() as usize;
    let original = object.clone();

    let mut stack = [0usize; 1];
    stack[0] = object_address;
    let mut ecx_target = [0u8; 0x38];
    ecx_target[0x34..0x38].copy_from_slice(&0u32.to_le_bytes());
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_target.as_ptr() as usize;

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    embed_system44_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), &[0x82, 0xa0, 0x82, 0xa2]);
    assert_eq!(split, Some(ROLE_NAME));

    let config = HookConfig::embed_system44_before();
    let write = embed_system44_embed_callback(&config, &context, b"hello\0").expect("embed op");

    let mut saw_text = false;
    let mut saw_size = false;
    let mut saw_capacity = false;
    for op in &write.ops {
        match op {
            EmbedOp::PointerToMemory {
                slot_address,
                buffer,
            } => {
                assert_eq!(*slot_address, object_address + SYSTEM44_TEXT_OFFSET);
                assert_eq!(buffer, b"hello\0");
                saw_text = true;
            }
            EmbedOp::InPlace { address, bytes } => {
                if *address == object_address + SYSTEM44_SIZE_OFFSET {
                    assert_eq!(bytes, &6i32.to_le_bytes().to_vec());
                    saw_size = true;
                } else if *address == object_address + SYSTEM44_CAPACITY_OFFSET {
                    assert_eq!(bytes, &6i32.to_le_bytes().to_vec());
                    saw_capacity = true;
                } else {
                    panic!("unexpected in-place address {address:#x}");
                }
            }
            other => panic!("unexpected op {other:?}"),
        }
    }
    assert!(saw_text && saw_size && saw_capacity);

    object.fill(0xAA);
    embed_system44_hook_after(
        &context,
        &HookParam::default(),
        &mut FilterBuffer::default(),
        &mut None,
    );
    assert_eq!(object, original);
}

#[test]
fn embed_system44_callback_returns_none_when_arg_address_is_zero() {
    let _guard = SYSTEM44_STATE_TEST_LOCK.lock().unwrap();
    let mut stack = [0usize; 1];
    stack[0] = 0;
    let context = context_with_stack(stack.as_mut_ptr());
    let config = HookConfig::embed_system44_before();
    assert!(embed_system44_embed_callback(&config, &context, b"a\0").is_none());
}

#[test]
#[cfg(target_arch = "x86")]
fn embed_system44_hook_before_rejects_out_of_range_split() {
    let (mut object, _text_storage) = make_system44_arg(&[0x82, 0xa0, 0x82, 0xa2], 5, 5, 0);
    let object_address = object.as_mut_ptr() as usize;
    let mut stack = [0usize; 1];
    stack[0] = object_address;

    for split in [0x100u32, 0x0eu32] {
        let mut ecx_target = [0u8; 0x38];
        ecx_target[0x34..0x38].copy_from_slice(&split.to_le_bytes());
        let mut context = context_with_stack(stack.as_mut_ptr());
        context.ecx = ecx_target.as_ptr() as usize;

        let mut buffer = FilterBuffer::default();
        let mut split_out = None;
        embed_system44_hook_before(&context, &HookParam::default(), &mut buffer, &mut split_out);
        assert!(buffer.is_empty(), "split {split:#x} should be rejected");
        assert_eq!(split_out, None);
    }
}

#[test]
#[cfg(target_arch = "x86")]
fn embed_system44_hook_before_rejects_invalid_arg() {
    let (mut object, _text_storage) = make_system44_arg(&[0x82, 0xa0, 0x82, 0xa2], 999, 999, 0);
    let object_address = object.as_mut_ptr() as usize;
    let mut stack = [0usize; 1];
    stack[0] = object_address;
    let mut ecx_target = [0u8; 0x38];
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_target.as_ptr() as usize;
    ecx_target[0x34..0x38].copy_from_slice(&0u32.to_le_bytes());

    let mut buffer = FilterBuffer::default();
    let mut split_out = None;
    embed_system44_hook_before(&context, &HookParam::default(), &mut buffer, &mut split_out);
    assert!(buffer.is_empty());
}

#[test]
#[cfg(target_arch = "x86")]
fn embed_system44_hook_before_reports_scenario_role() {
    let text: Vec<u8> = std::iter::repeat_n([0x82u8, 0xa0u8], 7).flatten().collect();
    assert_eq!(text.len(), 14);
    let (mut object, _text_storage) = make_system44_arg(&text, 15, 15, 0);
    let object_address = object.as_mut_ptr() as usize;
    let mut stack = [0usize; 1];
    stack[0] = object_address;
    let mut ecx_target = [0u8; 0x38];
    ecx_target[0x34..0x38].copy_from_slice(&0x0fu32.to_le_bytes());
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_target.as_ptr() as usize;

    let mut buffer = FilterBuffer::default();
    let mut split_out = None;
    embed_system44_hook_before(&context, &HookParam::default(), &mut buffer, &mut split_out);
    assert_eq!(buffer.as_bytes(), text.as_slice());
    assert_eq!(split_out, Some(ROLE_SCENARIO));
}

#[test]
#[cfg(target_arch = "x86")]
fn embed_system44_hook_before_reports_other_role() {
    let text: Vec<u8> = std::iter::repeat_n([0x82u8, 0xa0u8], 7).flatten().collect();
    let (mut object, _text_storage) = make_system44_arg(&text, 15, 15, 0);
    let object_address = object.as_mut_ptr() as usize;
    let mut stack = [0usize; 1];
    stack[0] = object_address;
    let mut ecx_target = [0u8; 0x38];
    ecx_target[0x34..0x38].copy_from_slice(&100u32.to_le_bytes());
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_target.as_ptr() as usize;

    let mut buffer = FilterBuffer::default();
    let mut split_out = None;
    embed_system44_hook_before(&context, &HookParam::default(), &mut buffer, &mut split_out);
    assert_eq!(buffer.as_bytes(), text.as_slice());
    assert_eq!(split_out, Some(ROLE_OTHER));
}

#[test]
#[cfg(target_arch = "x86")]
fn embed_system44_hook_before_allows_short_other_text() {
    let (mut object, _text_storage) = make_system44_arg(&[0x82, 0xcd, 0x82, 0xa2], 5, 5, 0);
    let object_address = object.as_mut_ptr() as usize;
    let mut stack = [0usize; 1];
    stack[0] = object_address;
    let mut ecx_target = [0u8; 0x38];
    ecx_target[0x34..0x38].copy_from_slice(&50u32.to_le_bytes());
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_target.as_ptr() as usize;

    let mut buffer = FilterBuffer::default();
    let mut split_out = None;
    embed_system44_hook_before(&context, &HookParam::default(), &mut buffer, &mut split_out);
    assert_eq!(buffer.as_bytes(), &[0x82, 0xcd, 0x82, 0xa2]);
    assert_eq!(split_out, Some(ROLE_OTHER));
}

#[test]
#[cfg(target_arch = "x86")]
fn embed_system44_hook_before_skips_text_matching_previously_translated_hash() {
    let _guard = SYSTEM44_STATE_TEST_LOCK.lock().unwrap();
    reset_system44_state();

    let translated: &[u8] = &[0x82, 0xa4, 0x82, 0xa6];
    let (mut donor, _donor_text) = make_system44_arg(&[0x82, 0xa0, 0x82, 0xa2], 5, 5, 0);
    let donor_address = donor.as_mut_ptr() as usize;
    let mut donor_stack = [0usize; 1];
    donor_stack[0] = donor_address;
    let donor_context = context_with_stack(donor_stack.as_mut_ptr());
    let config = HookConfig::embed_system44_before();
    embed_system44_embed_callback(&config, &donor_context, translated).expect("embed op");

    let (mut object, _text_storage) = make_system44_arg(translated, 5, 5, 0);
    let object_address = object.as_mut_ptr() as usize;
    let mut stack = [0usize; 1];
    stack[0] = object_address;
    let mut ecx_target = [0u8; 0x38];
    ecx_target[0x34..0x38].copy_from_slice(&0u32.to_le_bytes());
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_target.as_ptr() as usize;

    let mut buffer = FilterBuffer::default();
    let mut split_out = None;
    embed_system44_hook_before(&context, &HookParam::default(), &mut buffer, &mut split_out);
    assert!(
        buffer.is_empty(),
        "이미 번역된 텍스트는 다시 번역하지 않는다"
    );
}
