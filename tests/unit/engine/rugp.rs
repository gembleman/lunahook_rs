use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_matches_the_rugp_executable_half() {
    let adapter = RugpAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, ["rugp.exe"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
    let wrong = DetectionEvidence::new(Architecture::X64, ["rugp.exe"]);
    assert_wrong_arch(adapter.detect(&wrong), Architecture::X86, Architecture::X64);
}

#[test]
fn get_cached_font_hooks_the_export_address() {
    let candidates = rugp_x86(Some(0x7f00_1234));
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x7f00_1234);
    assert_eq!(candidates[0].config.name, "UnivUI::GetCachedFont");
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::CODEC_ANSI_BE)
    );
    let param = candidates[0].config.hook_param(0x7f00_1234).unwrap();
    assert_eq!(
        param.offset,
        StackSlot::X86(X86StackSlot(1)).byte_offset().unwrap() as i32
    );
}

#[test]
fn missing_export_attaches_nothing() {
    assert!(rugp_x86(None).is_empty());
}

#[test]
fn vm60_signature_uses_the_tagged_module_range() {
    let pattern = BytePattern::parse(RUGP2_SIG).unwrap();
    let base = 0x1000_0000;
    let mut bytes = vec![0xcc; pattern.len() + 16];
    bytes[..pattern.len()].copy_from_slice(pattern.bytes());
    let wrong = ScanRange::new(base + 0x10_000, bytes.clone(), true)
        .unwrap()
        .with_module("other.dll");
    let right = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module("VM60.DLL");
    let input = ScanEvidence::new(Architecture::X86, [wrong, right]);
    let candidates = rugp_modules(&input);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 8);
    assert_eq!(candidates[0].config.name, "rUGP2");
}

#[test]
fn rugp1_normal_search_starts_after_0x20000() {
    let base = 0x0040_0000;
    let mut bytes = vec![0xcc; 0x20_100];
    bytes[0..6].copy_from_slice(&[0x81, 0x12, 0x40, 0x81, 0, 0]);
    bytes[0x20_00c..0x20_010].copy_from_slice(&[0xcc; 4]);
    bytes[0x20_010..0x20_016].copy_from_slice(&[0x81, 0x34, 0x40, 0x81, 0, 0]);
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module(RVMM_MODULE);
    let candidate = find_rugp1(&range, base + 0x20_000).unwrap();
    assert_eq!(candidate.address, base + 0x20_010);
}

#[test]
fn rugp1_fallback_uses_boundary_pointer_and_nop_walk() {
    let base = 0x0050_0000;
    let boundary = (base + 0x20_000) as u32;
    let mut bytes = vec![0xcc; 0x300];
    bytes[0x80..0x84].copy_from_slice(&[0x90; 4]);
    bytes[0x84..0x88].copy_from_slice(&boundary.to_le_bytes());
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module(RVMM_MODULE);
    let candidate = find_rugp1_fallback(&range, base, base + 0x20_000).unwrap();
    assert_eq!(candidate.address, base + 0x84);
}

#[test]
fn rugp1_and_rugp3_keep_original_split_and_context_modes() {
    let unique = rugp1_config(true).hook_param(0x1000).unwrap();
    let general = rugp1_config(false).hook_param(0x1000).unwrap();
    assert!(!unique.flags.contains(HookType::USING_SPLIT));
    assert!(general.flags.contains(HookType::USING_SPLIT));
    assert!(
        !rugp3_config(false)
            .hook_param(0x1000)
            .unwrap()
            .flags
            .contains(HookType::NO_CONTEXT)
    );
    let fallback = rugp3_config(true).hook_param(0x1000).unwrap();
    assert!(fallback.flags.contains(HookType::NO_CONTEXT));
    assert!(fallback.flags.contains(HookType::USING_SPLIT));
}

#[test]
fn iat_slot_prefers_non_executable_module_range() {
    let function = 0x1234_5678usize;
    let executable = ScanRange::new(0x1000, function.to_le_bytes(), true)
        .unwrap()
        .with_module(RVMM_MODULE);
    let data = ScanRange::new(0x2000, function.to_le_bytes(), false)
        .unwrap()
        .with_module(RVMM_MODULE);
    let input = ScanEvidence::new(Architecture::X86, [executable, data]);
    assert_eq!(find_iat_slot(&input, RVMM_MODULE, function), Some(0x2000));
}

#[cfg(target_arch = "x86")]
static RUGP1_SLOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_arch = "x86")]
fn reset_rugp1_slot() {
    RUGP1_SLOT.store(RUGP1_SLOT_NONE, Ordering::SeqCst);
}

#[cfg(target_arch = "x86")]
fn rugp1_ctx_with_stack(stack: *mut usize) -> HookContext {
    HookContext {
        eflags: 0,
        edi: 0,
        esi: 0,
        ebp: 0,
        esp: 0,
        ebx: 0,
        edx: 0,
        ecx: 0,
        eax: 0,
        stack,
        xmm: [crate::context::XmmRegister { lo: 0, hi: 0 }; 8],
    }
}

#[cfg(target_arch = "x86")]
fn rugp1_hp(unique_xref: bool) -> crate::params::HookParam {
    rugp1_config(unique_xref)
        .hook_param(0x400000)
        .expect("rugp1_config hook_param")
}

#[cfg(target_arch = "x86")]
#[test]
fn first_call_latches_the_found_slot_and_stays_splitless() {
    let _guard = RUGP1_SLOT_TEST_LOCK.lock().unwrap();
    reset_rugp1_slot();

    let mut stack = [0usize; 4];
    stack[0] = 0x0041;
    let context = rugp1_ctx_with_stack(stack.as_mut_ptr());
    let hp = rugp1_hp(false);

    let mut buffer = FilterBuffer::default();
    let mut split = Some(0xdead);
    rugp1_general_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), 0x0041u16.to_le_bytes());
    assert_eq!(split, None);
    assert_eq!(RUGP1_SLOT.load(Ordering::SeqCst), 1);

    reset_rugp1_slot();
}

#[cfg(target_arch = "x86")]
#[test]
fn latched_slot_is_read_unconditionally_even_if_it_would_fail_the_scan() {
    let _guard = RUGP1_SLOT_TEST_LOCK.lock().unwrap();
    reset_rugp1_slot();
    RUGP1_SLOT.store(1, Ordering::SeqCst);

    let mut stack = [0usize; 4];
    stack[0] = 0x1234_0041;
    let context = rugp1_ctx_with_stack(stack.as_mut_ptr());
    let hp = rugp1_hp(false);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rugp1_general_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"A");

    reset_rugp1_slot();
}

#[cfg(target_arch = "x86")]
#[test]
fn general_variant_splits_on_slot_two() {
    let _guard = RUGP1_SLOT_TEST_LOCK.lock().unwrap();
    reset_rugp1_slot();
    RUGP1_SLOT.store(3, Ordering::SeqCst);

    let mut stack = [0usize; 4];
    stack[1] = 0x5678;
    stack[2] = 0x0042;
    let context = rugp1_ctx_with_stack(stack.as_mut_ptr());
    let hp = rugp1_hp(false);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rugp1_general_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"B");
    assert_eq!(split, Some(0x5678));

    reset_rugp1_slot();
}

#[cfg(target_arch = "x86")]
#[test]
fn unique_variant_never_splits_on_slot_two() {
    let _guard = RUGP1_SLOT_TEST_LOCK.lock().unwrap();
    reset_rugp1_slot();
    RUGP1_SLOT.store(3, Ordering::SeqCst);

    let mut stack = [0usize; 4];
    stack[1] = 0x5678;
    stack[2] = 0x0042;
    let context = rugp1_ctx_with_stack(stack.as_mut_ptr());
    let hp = rugp1_hp(true);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rugp1_unique_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"B");
    assert_eq!(split, None);

    reset_rugp1_slot();
}

#[cfg(target_arch = "x86")]
#[test]
fn first_call_finding_nothing_leaves_the_latch_undecided() {
    let _guard = RUGP1_SLOT_TEST_LOCK.lock().unwrap();
    reset_rugp1_slot();

    let mut stack = [0x1234_0001usize; 4];
    stack[0] = 0x1234_0001;
    stack[1] = 0x5678_0002;
    stack[2] = 0x9abc_0003;
    stack[3] = 0xdef0_0004;
    let context = rugp1_ctx_with_stack(stack.as_mut_ptr());
    let hp = rugp1_hp(false);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rugp1_general_text_fun(&context, &hp, &mut buffer, &mut split);

    assert!(buffer.as_bytes().is_empty());
    assert_eq!(RUGP1_SLOT.load(Ordering::SeqCst), RUGP1_SLOT_NONE);

    reset_rugp1_slot();
}
