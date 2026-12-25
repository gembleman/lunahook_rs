use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

fn context_with_stack(stack: *mut usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

fn boundary_and_sig(bytes: &mut [u8], sig_offset: usize, sig: &[u8]) {
    bytes[sig_offset - 4..sig_offset].copy_from_slice(&[0xcc; 4]);
    bytes[sig_offset..sig_offset + sig.len()].copy_from_slice(sig);
}

static UNICORN_STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn reset_unicorn_state() {
    UNICORN_TEXT_CACHE.lock().unwrap().clear();
    *UNICORN_PENDING_WRITE.lock().unwrap() = None;
}

#[test]
fn detect_matches_szs_glob() {
    let adapter = UnicornAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["script.szs"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let data = DetectionEvidence::new(Architecture::X86, vec!["Data/arc.szs"]);
    assert_eq!(adapter.detect(&data), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["script.pac"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn detect_anesen_requires_all_six_literal_dirs() {
    let adapter = UnicornAnesenAdapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec!["BGM", "DATA", "MGD", "MSD", "SE", "VOICE"],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial =
        DetectionEvidence::new(Architecture::X86, vec!["BGM", "DATA", "MGD", "MSD", "SE"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_insert_hooks_the_match_with_edi_indirect() {
    let adapter = UnicornAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(INSERT_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(param.flags.contains(HookType::DATA_INDIRECT));
            assert_eq!(param.offset, -36);
            assert_eq!(param.index, 0);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_anesen_resolves_enclosing_function() {
    let adapter = UnicornAnesenAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x10c..0x110].fill(0xcc);
    let sig = crate::discovery::BytePattern::must_parse(ANESEN_SIG)
        .bytes()
        .to_vec();
    bytes[0x120..0x120 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x110);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::USING_STRING));
            assert_eq!(param.offset, 16);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn detect_role_identifies_scenario_and_name_and_unknown_from_retaddr_bytes() {
    let mut mem = vec![0u8; 32];
    let retaddr = mem.as_mut_ptr() as usize + 16;
    mem[3] = 0xc6;
    mem[4] = 0x84;
    mem[5] = 0x24;
    mem[6] = 0xff;
    assert_eq!(detect_role(retaddr), ROLE_SCENARIO);

    let mut mem2 = vec![0u8; 32];
    let retaddr2 = mem2.as_mut_ptr() as usize + 16;
    mem2[3] = 0x8d;
    mem2[4] = 0x84;
    mem2[5] = 0x24;
    assert_eq!(detect_role(retaddr2), ROLE_NAME);

    let mut mem3 = vec![0u8; 32];
    let retaddr3 = mem3.as_mut_ptr() as usize + 16;
    mem3[7] = 0x89;
    mem3[8] = 0x44;
    mem3[9] = 0x24;
    assert_eq!(detect_role(retaddr3), ROLE_NAME);

    let mem4 = [0u8; 32];
    let retaddr4 = mem4.as_ptr() as usize + 16;
    assert_eq!(detect_role(retaddr4), ROLE_UNKNOWN);
}

const CONTINUATION_LINE1: [u8; 4] = [0x82, 0xa0, 0x82, 0xa2];
const CONTINUATION_LINE2: [u8; 4] = [0x82, 0xa4, 0x82, 0xa6];

fn continuation_line_buffer() -> (Vec<u8>, usize) {
    let mut mem = CONTINUATION_LINE1.to_vec();
    mem.extend_from_slice(&[0, 0, 0, 0]);
    mem.extend_from_slice(&[0xab, 0xab, 0xab, 0xab]);
    mem.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0a]);
    let line2_offset = mem.len();
    mem.extend_from_slice(&CONTINUATION_LINE2);
    mem.push(0);
    mem.extend_from_slice(&[0u8; 16]);
    (mem, line2_offset)
}

fn continuation_line_merged() -> Vec<u8> {
    let mut merged = CONTINUATION_LINE1.to_vec();
    merged.push(0x0a);
    merged.extend_from_slice(&CONTINUATION_LINE2);
    merged
}

#[test]
fn text_storage_load_merges_continuation_lines_with_lf_separator() {
    let (mem, _line2_offset) = continuation_line_buffer();
    let address = mem.as_ptr() as usize;
    assert_eq!(text_storage_load(address), continuation_line_merged());
}

#[test]
fn text_storage_save_ops_blanks_continuation_line_bytes_with_spaces() {
    let (mem, line2_offset) = continuation_line_buffer();
    let address = mem.as_ptr() as usize;

    let ops = text_storage_save_ops(address);
    assert_eq!(ops.len(), 1);
    match &ops[0] {
        EmbedOp::InPlace {
            address: op_addr,
            bytes,
        } => {
            assert_eq!(*op_addr, address + line2_offset);
            assert_eq!(bytes, &vec![b' '; CONTINUATION_LINE2.len()]);
        }
        other => panic!("expected InPlace, got {other:?}"),
    }
}

#[test]
fn text_storage_load_and_save_are_noop_for_single_line_text() {
    let mut mem = b"solo".to_vec();
    mem.extend_from_slice(&[0u8; 16]);
    let address = mem.as_ptr() as usize;
    assert_eq!(text_storage_load(address), b"solo".to_vec());
    assert!(text_storage_save_ops(address).is_empty());
}

#[test]
fn text_cache_evicts_oldest_beyond_capacity_and_exists_does_not_reorder() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    reset_unicorn_state();

    for i in 0..30u64 {
        text_cache_put(i);
    }
    assert!(text_cache_contains(0));
    assert!(text_cache_contains(29));

    text_cache_put(30);
    assert!(!text_cache_contains(0));
    assert!(text_cache_contains(30));
    assert!(text_cache_contains(1));
}

#[test]
fn unicorn_other_text_fun_fills_buffer_for_matching_retaddr_and_size() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    reset_unicorn_state();

    let mut retbuf = [0xd9u8, 0xee, 0, 0];
    let retaddr = retbuf.as_mut_ptr() as usize;
    let text = b"\x82\xa0\x82\xa2\0";

    let mut stack = [retaddr, text.as_ptr() as usize, 4usize];
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    unicorn_other_text_fun(&context, &HookParam::default(), &mut buffer, &mut None);
    assert_eq!(buffer.as_bytes(), &text[..4]);
}

#[test]
fn unicorn_other_text_fun_skips_wrong_retaddr_ascii_text_and_cached_text() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    reset_unicorn_state();

    let text = b"\x82\xa0\x82\xa2\0";

    let mut retbuf_bad = [0x00u8, 0x00, 0, 0];
    let mut stack1 = [
        retbuf_bad.as_mut_ptr() as usize,
        text.as_ptr() as usize,
        4usize,
    ];
    let context1 = context_with_stack(stack1.as_mut_ptr());
    let mut buffer1 = FilterBuffer::default();
    unicorn_other_text_fun(&context1, &HookParam::default(), &mut buffer1, &mut None);
    assert!(buffer1.is_empty());

    let mut retbuf = [0xd9u8, 0xee, 0, 0];
    let ascii_text = b"abcd\0";
    let mut stack2 = [
        retbuf.as_mut_ptr() as usize,
        ascii_text.as_ptr() as usize,
        4usize,
    ];
    let context2 = context_with_stack(stack2.as_mut_ptr());
    let mut buffer2 = FilterBuffer::default();
    unicorn_other_text_fun(&context2, &HookParam::default(), &mut buffer2, &mut None);
    assert!(buffer2.is_empty());

    let mut stack3 = [retbuf.as_mut_ptr() as usize, text.as_ptr() as usize, 3usize];
    let context3 = context_with_stack(stack3.as_mut_ptr());
    let mut buffer3 = FilterBuffer::default();
    unicorn_other_text_fun(&context3, &HookParam::default(), &mut buffer3, &mut None);
    assert!(buffer3.is_empty());

    text_cache_put(djb2(&text[..4]));
    let mut stack4 = [retbuf.as_mut_ptr() as usize, text.as_ptr() as usize, 4usize];
    let context4 = context_with_stack(stack4.as_mut_ptr());
    let mut buffer4 = FilterBuffer::default();
    unicorn_other_text_fun(&context4, &HookParam::default(), &mut buffer4, &mut None);
    assert!(buffer4.is_empty());
}

#[test]
fn unicorn_other_embed_callback_writes_pointer_and_size_ops() {
    let mut stack = [0usize; 3];
    let context = context_with_stack(stack.as_mut_ptr());
    let translated = b"hello\0world";
    let config = HookConfig::embed_unicorn_other();
    let write = unicorn_other_embed_callback(&config, &context, translated).expect("write");
    assert_eq!(write.ops.len(), 2);

    let slot1 = context.stack_slot_address(1).unwrap();
    let slot2 = context.stack_slot_address(2).unwrap();
    match &write.ops[0] {
        EmbedOp::PointerToMemory {
            slot_address,
            buffer,
        } => {
            assert_eq!(*slot_address, slot1);
            assert_eq!(buffer, b"hello\0");
        }
        other => panic!("expected PointerToMemory, got {other:?}"),
    }
    match &write.ops[1] {
        EmbedOp::InPlace { address, bytes } => {
            assert_eq!(*address, slot2);
            assert_eq!(bytes, &5usize.to_ne_bytes().to_vec());
        }
        other => panic!("expected InPlace, got {other:?}"),
    }
}

#[test]
fn unicorn_embed_text_fun_after_writes_translated_text_truncated_to_current_length() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    reset_unicorn_state();

    let target = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(target, 0);
    let original = b"abcdefgh\0";
    unsafe {
        std::ptr::copy_nonoverlapping(original.as_ptr(), target as *mut u8, original.len());
    }

    *UNICORN_PENDING_WRITE.lock().unwrap() = Some(UnicornPendingWrite {
        target_address: target,
        source: b"HELLO WORLD TRANSLATED".to_vec(),
    });

    unicorn_embed_text_fun_after(
        &context_with_stack(std::ptr::null_mut()),
        &HookParam::default(),
        &mut FilterBuffer::default(),
        &mut None,
    );

    let written = crate::engine::safe_read::c_string(target, 64);
    assert_eq!(written, b"HELLO WO".to_vec());
    assert!(UNICORN_PENDING_WRITE.lock().unwrap().is_none());

    unsafe { VirtualFree(target as *mut _, 0, MEM_RELEASE) };
}

#[test]
fn unicorn_embed_text_fun_after_is_noop_without_pending_write() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    reset_unicorn_state();

    unicorn_embed_text_fun_after(
        &context_with_stack(std::ptr::null_mut()),
        &HookParam::default(),
        &mut FilterBuffer::default(),
        &mut None,
    );
    assert!(UNICORN_PENDING_WRITE.lock().unwrap().is_none());
}

#[cfg(target_arch = "x86")]
#[test]
fn unicorn_embed_text_fun_extracts_name_role_and_strips_space_marker() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    TEXT_OFFSET.store(0, Ordering::Relaxed);

    let text = b"\x82\xa0\x81\x40\x82\xa2\0";
    let ecx_slot: [usize; 1] = [text.as_ptr() as usize];

    let mut retbuf = vec![0u8; 32];
    let retaddr = retbuf.as_mut_ptr() as usize + 16;
    retbuf[3] = 0x8d;
    retbuf[4] = 0x84;
    retbuf[5] = 0x24;

    let mut stack = [retaddr];
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_slot.as_ptr() as usize;

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    unicorn_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(split, Some(ROLE_NAME));
    assert_eq!(buffer.as_bytes(), b"\x82\xa0\x82\xa2");
}

#[cfg(target_arch = "x86")]
#[test]
fn unicorn_embed_callback_name_role_stores_pending_write_without_ops() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    reset_unicorn_state();
    TEXT_OFFSET.store(0, Ordering::Relaxed);

    let text = b"\x82\xa0\x82\xa2\0";
    let ecx_slot: [usize; 1] = [text.as_ptr() as usize];

    let mut retbuf = vec![0u8; 32];
    let retaddr = retbuf.as_mut_ptr() as usize + 16;
    retbuf[3] = 0x8d;
    retbuf[4] = 0x84;
    retbuf[5] = 0x24;

    let mut stack = [retaddr, 0x5678usize];
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_slot.as_ptr() as usize;

    let translated = b"translated\0";
    let config = HookConfig::embed_unicorn_before();
    let write = unicorn_embed_callback(&config, &context, translated);
    assert!(write.is_none());

    let pending = UNICORN_PENDING_WRITE.lock().unwrap();
    let pending = pending.as_ref().expect("pending write stored");
    assert_eq!(pending.target_address, 0x5678);
    assert_eq!(pending.source, b"translated".to_vec());
}

#[cfg(target_arch = "x86")]
#[test]
fn unicorn_embed_callback_returns_none_and_skips_pending_write_when_translation_unchanged() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    reset_unicorn_state();
    TEXT_OFFSET.store(0, Ordering::Relaxed);

    let text = b"\x82\xa0\x82\xa2\0";
    let ecx_slot: [usize; 1] = [text.as_ptr() as usize];

    let mut retbuf = vec![0u8; 32];
    let retaddr = retbuf.as_mut_ptr() as usize + 16;
    retbuf[3] = 0x8d;
    retbuf[4] = 0x84;
    retbuf[5] = 0x24;

    let mut stack = [retaddr, 0x9999usize];
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_slot.as_ptr() as usize;

    let translated = b"\x82\xa0\x82\xa2\0";
    let config = HookConfig::embed_unicorn_before();
    let write = unicorn_embed_callback(&config, &context, translated);
    assert!(write.is_none());
    assert!(UNICORN_PENDING_WRITE.lock().unwrap().is_none());
}

#[cfg(target_arch = "x86")]
#[test]
fn unicorn_embed_callback_scenario_blanks_continuation_line_and_stores_pending_write() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    reset_unicorn_state();
    TEXT_OFFSET.store(0, Ordering::Relaxed);

    let text_ptr = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(text_ptr, 0);

    let (mem, line2_offset) = continuation_line_buffer();
    unsafe {
        std::ptr::copy_nonoverlapping(mem.as_ptr(), text_ptr as *mut u8, mem.len());
    }

    let ecx_slot: [usize; 1] = [text_ptr];

    let mut retbuf = vec![0u8; 32];
    let retaddr = retbuf.as_mut_ptr() as usize + 16;
    retbuf[3] = 0xc6;
    retbuf[4] = 0x84;
    retbuf[5] = 0x24;

    let mut stack = [retaddr, 0x1234usize];
    let mut context = context_with_stack(stack.as_mut_ptr());
    context.ecx = ecx_slot.as_ptr() as usize;

    let translated = b"hello\0";
    let config = HookConfig::embed_unicorn_before();
    let write = unicorn_embed_callback(&config, &context, translated).expect("embed write");
    assert_eq!(write.ops.len(), 1);
    match &write.ops[0] {
        EmbedOp::InPlace { address, bytes } => {
            assert_eq!(*address, text_ptr + line2_offset);
            assert_eq!(bytes, &vec![b' '; CONTINUATION_LINE2.len()]);
        }
        other => panic!("expected InPlace, got {other:?}"),
    }

    {
        let pending = UNICORN_PENDING_WRITE.lock().unwrap();
        let pending = pending.as_ref().expect("pending write stored");
        assert_eq!(pending.target_address, 0x1234);
        assert_eq!(pending.source, b"hello".to_vec());
    }

    unsafe { VirtualFree(text_ptr as *mut _, 0, MEM_RELEASE) };
}

const UNICORN_EMBED_BEFORE_BYTES: [u8; 16] = [
    0x8b, 0x81, 0x14, 0x01, 0x00, 0x00, 0x8b, 0x54, 0x24, 0x04, 0x56, 0x33, 0xf6, 0x80, 0x38, 0x00,
];

const UNICORN_OTHER_BYTES: [u8; 16] = [
    0x72, 0x0e, 0x8b, 0x46, 0x04, 0x5f, 0xc6, 0x00, 0x00, 0x8b, 0xc6, 0x5e, 0x5d, 0xc2, 0x08, 0x00,
];

#[test]
fn discover_installs_embed_scenario_pair_and_reads_text_offset() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    bytes[0x100..0x110].copy_from_slice(&UNICORN_EMBED_BEFORE_BYTES);
    bytes[0x110..0x114].copy_from_slice(&[0xc2, 0x04, 0x00, 0xcc]);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = UnicornAdapter.discover(&input);
    let candidates = res.candidates();

    let embed: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "EMbedUnicorn")
        .collect();
    assert_eq!(embed.len(), 2);
    assert_eq!(embed[0].address, base + 0x100);
    assert_eq!(embed[1].address, base + 0x110);
    assert_eq!(TEXT_OFFSET.load(Ordering::Relaxed), 0x114);

    let hp = embed[0].config.hook_param(embed[0].address).unwrap();
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::EMBED_DYNA_SJIS));
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert_eq!(hp.line_separator_units, &[b'\\' as u16, b'n' as u16][..]);

    assert!(
        candidates
            .iter()
            .all(|c| c.config.name != "EMbedUnicornOther")
    );
}

#[test]
fn discover_skips_other_hook_when_scenario_pattern_is_missing() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    boundary_and_sig(&mut bytes, 0x400, &UNICORN_OTHER_BYTES);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = UnicornAdapter.discover(&input);
    let candidates = res.candidates();

    assert!(
        candidates
            .iter()
            .all(|c| c.config.name != "EMbedUnicornOther")
    );
    assert!(candidates.iter().all(|c| c.config.name != "EMbedUnicorn"));
}

#[test]
fn discover_installs_other_hook_only_after_scenario_succeeds() {
    let _guard = UNICORN_STATE_TEST_LOCK.lock().unwrap();
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    bytes[0x100..0x110].copy_from_slice(&UNICORN_EMBED_BEFORE_BYTES);
    bytes[0x110..0x114].copy_from_slice(&[0xc2, 0x04, 0x00, 0xcc]);
    boundary_and_sig(&mut bytes, 0x400, &UNICORN_OTHER_BYTES);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = UnicornAdapter.discover(&input);
    let candidates = res.candidates();

    let other: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "EMbedUnicornOther")
        .collect();
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].address, base + 0x400);
    let hp = other[0].config.hook_param(other[0].address).unwrap();
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.flags.contains(HookType::USING_STRING));
}
