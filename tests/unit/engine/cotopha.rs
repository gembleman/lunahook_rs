use super::*;
use crate::engine::test_support::{evidence, executable};
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::HookParam;

static TEXT_SIZE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn detect_matches_on_noa_file() {
    let input = DetectionEvidence::new(Architecture::X86, ["data.noa"]);
    assert_eq!(CotophaAdapter.detect(&input), DetectionResult::Match);

    let input_sub = DetectionEvidence::new(Architecture::X86, ["data/script.noa"]);
    assert_eq!(CotophaAdapter.detect(&input_sub), DetectionResult::Match);
}

#[test]
fn filter_strips_ruby_and_control_tags() {
    let input_str = "\\h:\\f;MsgFont:\\s:\\c;DAD4FF:\\v:Hello\\n:World";
    let u16_units: Vec<u16> = input_str.encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&u16_units);
    let hp = HookParam::default();

    cotopha_filter(&mut buf, &hp);

    let decoded = buf.as_utf16();
    let result_str = String::from_utf16_lossy(&decoded);
    assert_eq!(result_str, "Hello World ");
}

#[test]
fn filter_handles_ruby_kanji_extraction() {
    let input_str = "\\r;kanji;ruby:";
    let u16_units: Vec<u16> = input_str.encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&u16_units);
    let hp = HookParam::default();

    cotopha_filter(&mut buf, &hp);

    let decoded = buf.as_utf16();
    let result_str = String::from_utf16_lossy(&decoded);
    assert_eq!(result_str, "kanji ");
}

fn caller_range(
    base: usize,
    call_off: usize,
    slot_off: usize,
    sig_off: usize,
    textmetrics: usize,
    sig: u32,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;
    bytes[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    bytes[slot_off..slot_off + 4].copy_from_slice(&(textmetrics as u32).to_le_bytes());
    bytes[sig_off..sig_off + 4].copy_from_slice(&sig.to_le_bytes());
    bytes
}

#[test]
fn hook1_finds_the_get_text_metrics_caller() {
    let base = 0x0010_0000usize;
    let textmetrics = 0x7ff8_abc0usize;

    for sig in [0x00ec_8b55u32, 0x00dc_8b53, 0x0000_a164] {
        let bytes = caller_range(base, 0x2000, 0x3000, 0x1f00, textmetrics, sig);
        let input = evidence(vec![executable(base, bytes)]);
        let candidates = CotophaAdapter
            .discover_full(&input, Some(textmetrics), None, None)
            .candidates()
            .to_vec();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address, base + 0x1f00);
        assert_eq!(candidates[0].config.name, "Cotopha");
    }

    let bytes = caller_range(base, 0x2000, 0x3000, 0x1f00, textmetrics, 0x00ec_8b55);
    let input = evidence(vec![executable(base, bytes)]);
    assert!(
        CotophaAdapter
            .discover_full(&input, None, None, None)
            .candidates()
            .is_empty()
    );
}

unsafe extern "C" fn stub_heap_length(_heap: usize, _block: usize) -> i32 {
    6
}

fn stub_heap_length_address() -> usize {
    stub_heap_length as *const () as usize
}

#[test]
fn hook2_needs_both_exports() {
    let input = evidence(vec![executable(0x0010_0000, vec![0x41; 0x100])]);
    let get_length = stub_heap_length_address();

    let candidates = CotophaAdapter
        .discover_full(&input, None, Some(0x4010), Some(get_length))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x4010);
    assert_eq!(candidates[0].config.name, "Cotopha2");

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
    assert_eq!(hp.flags, HookType::CODEC_UTF16 | HookType::USING_STRING);
    assert!(hp.filter_fun.is_some());
    assert!(hp.text_fun.is_some());

    assert!(
        CotophaAdapter
            .discover_full(&input, None, Some(0x4010), None)
            .candidates()
            .is_empty()
    );
    assert!(
        CotophaAdapter
            .discover_full(&input, None, None, Some(get_length))
            .candidates()
            .is_empty()
    );
}

#[test]
fn hook43_wins_over_hook2() {
    let base = 0x0010_0000usize;
    let mut bytes = vec![0x00; 0x1000];
    let sig3 = [
        0x8b, 0x75, 0xb8, 0x8b, 0xce, 0x50, 0xc6, 0x45, 0xfc, 0x01, 0xe8,
    ];
    bytes[0x300..0x300 + sig3.len()].copy_from_slice(&sig3);
    let input = evidence(vec![executable(base, bytes)]);

    let names: Vec<&str> = CotophaAdapter
        .discover_full(&input, None, Some(0x4010), Some(stub_heap_length_address()))
        .candidates()
        .iter()
        .map(|candidate| candidate.config.name)
        .collect();
    assert_eq!(names, vec!["Cotopha3_EWideString"]);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn hook1_text_fun_assigns_roles() {
    let _guard = TEXT_SIZE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    fn run(stack: &mut [usize], text: usize) -> (Option<usize>, Vec<u16>) {
        let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
        stack[1] = text;
        context.stack = stack.as_mut_ptr();
        let mut buffer = FilterBuffer::new();
        let mut split = None;
        cotopha_hook1_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
        (split, buffer.as_utf16().to_vec())
    }

    let scenario: Vec<u16> = "ほんぶん\0".encode_utf16().collect();
    let name: Vec<u16> = "【なまえ】\0".encode_utf16().collect();
    let timestamp: Vec<u16> = "----/--/-- --:--\0".encode_utf16().collect();

    let mut stack = vec![0usize; 32];
    stack[2] = 0x1e;
    let (split, text) = run(&mut stack, scenario.as_ptr() as usize);
    assert_eq!(split, Some(1));
    assert_eq!(text, scenario[..scenario.len() - 1]);

    let (split, _) = run(&mut stack, name.as_ptr() as usize);
    assert_eq!(split, Some(2));

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    stack[1] = timestamp.as_ptr() as usize;
    context.stack = stack.as_mut_ptr();
    cotopha_hook1_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, None);
    assert!(buffer.is_empty());

    let mut stack = vec![0usize; 32];
    stack[2] = 0x1000;
    stack[3] = 0x1e;
    stack[5] = 0;
    let (split, _) = run(&mut stack, scenario.as_ptr() as usize);
    assert_eq!(split, Some(2));

    stack[5] = 9;
    let (split, _) = run(&mut stack, scenario.as_ptr() as usize);
    assert_eq!(split, Some(1));

    let mut stack = vec![0usize; 32];
    stack[2] = 0x1000;
    stack[3] = 0x1000;
    let (split, _) = run(&mut stack, scenario.as_ptr() as usize);
    assert_eq!(split, Some(3));
}

#[test]
#[cfg(target_arch = "x86_64")]
fn hook1_text_fun_updates_text_size() {
    let _guard = TEXT_SIZE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    fn run(stack: &mut [usize], text: usize) {
        let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
        stack[1] = text;
        context.stack = stack.as_mut_ptr();
        let mut buffer = FilterBuffer::new();
        let mut split = None;
        cotopha_hook1_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    }

    let scenario: Vec<u16> = "ほんぶん\0".encode_utf16().collect();
    let timestamp: Vec<u16> = "----/--/-- --:--\0".encode_utf16().collect();
    let mut stack = vec![0usize; 32];

    run(&mut stack, timestamp.as_ptr() as usize);
    assert_eq!(TEXT_SIZE.load(Ordering::Relaxed), 0);

    run(&mut stack, scenario.as_ptr() as usize);
    assert_eq!(TEXT_SIZE.load(Ordering::Relaxed), scenario.len() - 1);

    let empty: Vec<u16> = vec![0];
    run(&mut stack, empty.as_ptr() as usize);
    assert_eq!(TEXT_SIZE.load(Ordering::Relaxed), 0);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn attach_caller_target_picks_new_and_old_game_branches() {
    fn context_with(stack: &mut [usize]) -> crate::context::HookContext {
        let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
        context.stack = stack.as_mut_ptr();
        context
    }

    let scenario: Vec<u16> = "ほんぶん\0".encode_utf16().collect();
    let text_ptr = scenario.as_ptr() as usize;

    let mut stack = vec![0usize; 32];
    stack[1] = text_ptr;
    stack[13] = text_ptr;
    stack[12] = 0x00aa_bb00;
    stack[14] = 0x1111_2222;
    let context = context_with(&mut stack);
    assert_eq!(attach_caller_target(&context), Some(0x00aa_bb00));

    let mut stack = vec![0usize; 32];
    stack[1] = text_ptr;
    stack[13] = 0x5555_6666;
    stack[14] = text_ptr;
    let context = context_with(&mut stack);
    assert_eq!(attach_caller_target(&context), Some(0x5555_6666));

    let mut stack = vec![0usize; 32];
    stack[1] = text_ptr;
    stack[13] = 0x1;
    stack[14] = 0x2;
    let context = context_with(&mut stack);
    assert_eq!(attach_caller_target(&context), None);

    let timestamp: Vec<u16> = "----/--/-- --:--\0".encode_utf16().collect();
    let mut stack = vec![0usize; 32];
    stack[1] = timestamp.as_ptr() as usize;
    stack[13] = stack[1];
    stack[12] = 0x00aa_bb00;
    let context = context_with(&mut stack);
    assert_eq!(attach_caller_target(&context), None);
}

#[test]
fn mark_attach_caller_only_the_first_time() {
    let addr = 0x00c0_ffee_usize;
    ATTACHED_CALLERS.lock_ignore_poison().remove(&addr);

    assert!(mark_attach_caller(addr));
    assert!(!mark_attach_caller(addr));

    ATTACHED_CALLERS.lock_ignore_poison().remove(&addr);
}

#[test]
#[cfg(target_arch = "x86")]
fn apply_text_size_to_eax_matches_the_original_guard() {
    let _guard = TEXT_SIZE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    TEXT_SIZE.store(0, Ordering::Relaxed);
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.eax = 42;
    apply_text_size_to_eax(&mut context);
    assert_eq!(context.eax, 42, "textSize_가 0이면 eax를 그대로 둔다");

    TEXT_SIZE.store(7, Ordering::Relaxed);
    apply_text_size_to_eax(&mut context);
    assert_eq!(context.eax, 7, "textSize_가 있으면 eax에 되돌려 쓴다");

    TEXT_SIZE.store(0, Ordering::Relaxed);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn hook2_text_fun_cuts_at_the_reported_heap_length() {
    let text: Vec<u16> = "hello world\0".encode_utf16().collect();
    ESL_HEAP_GET_LENGTH.store(stub_heap_length_address(), Ordering::Relaxed);

    let mut stack = vec![0usize; 32];
    stack[1] = 0x1234;
    stack[2] = text.as_ptr() as usize;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    cotopha_hook2_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(
        String::from_utf16_lossy(&buffer.as_utf16()),
        "hel".to_string()
    );
}

#[test]
fn discover_matches_hook4_and_hook3() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    let sig4 = [
        0xcc, 0x55, 0x8b, 0xec, 0x51, 0x53, 0x56, 0x57, 0x8b, 0x7d, 0x08, 0x33, 0xf6, 0x8b, 0xd9,
        0x85, 0xff, 0x74, 0x0d,
    ];
    bytes[0x100..0x100 + sig4.len()].copy_from_slice(&sig4);

    let sig3 = [
        0x8b, 0x75, 0xb8, 0x8b, 0xce, 0x50, 0xc6, 0x45, 0xfc, 0x01, 0xe8,
    ];
    bytes[0x300..0x300 + sig3.len()].copy_from_slice(&sig3);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = CotophaAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x101);
    assert_eq!(candidates[1].address, base + 0x300);

    let hp4 = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp4.offset, 4);
    assert_eq!(
        hp4.flags,
        HookType::CODEC_UTF16 | HookType::USING_STRING | HookType::NO_CONTEXT
    );

    let hp3 = candidates[1]
        .config
        .hook_param(candidates[1].address)
        .unwrap();
    assert_eq!(hp3.offset, Register::Eax.reg_offset());
    assert_eq!(
        hp3.flags,
        HookType::CODEC_UTF16
            | HookType::USING_STRING
            | HookType::EMBED_ABLE
            | HookType::EMBED_AFTER_NEW
    );
}
