use super::*;
use crate::engine::test_support::{assert_wrong_arch, evidence, executable};
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_bootup_dat_and_gates_x64() {
    let adapter = BootupAdapter;
    let present = DetectionEvidence::new(Architecture::X86, ["Bootup.dat"]);
    assert_eq!(adapter.detect(&present), DetectionResult::Match);

    let nested = DetectionEvidence::new(Architecture::X86, ["data\\Bootup.dat"]);
    assert_eq!(adapter.detect(&nested), DetectionResult::NoMatch);
    let absent = DetectionEvidence::new(Architecture::X86, ["game.exe"]);
    assert_eq!(adapter.detect(&absent), DetectionResult::NoMatch);
    let x64 = DetectionEvidence::new(Architecture::X64, ["Bootup.dat"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn daylight_filter_strips_the_full_width_space() {
    let mut buffer = FilterBuffer::from_bytes(b"a\x81\x40b");
    bootup_daylight_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"ab");
}

fn caller_after_int3_range(
    base: usize,
    call_off: usize,
    slot_off: usize,
    entry_start: usize,
    textout: u32,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;
    bytes[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    bytes[slot_off..slot_off + 4].copy_from_slice(&textout.to_le_bytes());

    bytes[entry_start..entry_start + 6].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x55]);
    bytes
}

#[test]
fn gdi_half_hooks_the_textoutw_caller_in_daylight_layout() {
    let adapter = BootupAdapter;
    let base = 0x100000usize;
    let textout = 0x7ff8_abc0u32;
    let mut bytes = caller_after_int3_range(base, 0x2000, 0x3000, 0x1f00, textout);

    bytes[0x1f05..0x1f05 + DAYLIGHT_CHECK.len()].copy_from_slice(DAYLIGHT_CHECK);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(textout as usize), None, None, None)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, base + 0x1f05);
    assert_eq!(candidates[0].config.name, "BootupW");
}

#[test]
fn gdi_half_falls_back_to_textouta_for_old_games() {
    let adapter = BootupAdapter;
    let base = 0x100000usize;
    let textout_a = 0x7ff8_1234u32;
    let mut bytes = caller_after_int3_range(base, 0x2000, 0x3000, 0x1f00, textout_a);
    bytes[0x1f05..0x1f05 + DAYLIGHT_CHECK.len()].copy_from_slice(DAYLIGHT_CHECK);
    let input = evidence(vec![executable(base, bytes)]);

    let candidates = adapter
        .discover_full(&input, None, Some(textout_a as usize), None, None)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "BootupA");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_CHAR
            .union(HookType::NO_CONTEXT)
            .union(HookType::CODEC_ANSI_BE)
    );
}

#[test]
fn gdi_half_hooks_the_non_daylight_layout_with_a_text_fun() {
    let adapter = BootupAdapter;
    let base = 0x100000usize;
    let textout = 0x7ff8_abc0u32;

    let bytes = caller_after_int3_range(base, 0x2000, 0x3000, 0x1f00, textout);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(textout as usize), None, None, None)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1f05);
    assert_eq!(candidates[0].config.name, "BootupW");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_CHAR
            .union(HookType::NO_CONTEXT)
            .union(HookType::CODEC_UTF16)
    );
    assert!(candidates[0].config.text_fun.is_some());
}

fn lstr_range(
    base: usize,
    gchar_call: usize,
    gchar_entry: usize,
    lstr_call: usize,
    gchar: u32,
    lstrlen: u32,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x5000];
    for (call_off, slot_off, fun) in [
        (gchar_call, 0x4000usize, gchar),
        (lstr_call, 0x4100, lstrlen),
    ] {
        bytes[call_off] = 0xFF;
        bytes[call_off + 1] = 0x15;
        bytes[call_off + 2..call_off + 6]
            .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
        bytes[slot_off..slot_off + 4].copy_from_slice(&fun.to_le_bytes());
    }
    bytes[gchar_entry..gchar_entry + 6].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x55]);

    bytes[lstr_call + 6..lstr_call + 12].copy_from_slice(b"AB\0\0XY");
    bytes
}

#[test]
fn lstr_half_finds_the_last_gchar_caller_then_the_lstrlen_site() {
    let adapter = BootupAdapter;
    let base = 0x100000usize;
    let gchar = 0x7ff8_1111u32;
    let lstrlen = 0x7ff8_2222u32;
    let bytes = lstr_range(base, 0x2000, 0x1f00, 0x2100, gchar, lstrlen);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(
            &input,
            None,
            None,
            Some(gchar as usize),
            Some(lstrlen as usize),
        )
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, base + 0x2100);
    assert_eq!(candidates[0].config.name, "BootupLstrW");
}

#[test]
fn discover_full_needs_the_exports_and_gates_x64() {
    let adapter = BootupAdapter;
    let base = 0x100000usize;
    let input = evidence(vec![executable(base, vec![0x41; 0x4000])]);
    assert_eq!(
        adapter.discover_full(&input, None, None, None, None),
        DiscoveryResult::NoMatch
    );
    let x64 = ScanEvidence::new(Architecture::X64, []);
    assert!(matches!(
        adapter.discover_full(&x64, None, None, None, None),
        DiscoveryResult::Unsupported { .. }
    ));
}

#[cfg(target_arch = "x86")]
static BOOTUP_GDI_MODE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_arch = "x86")]
fn reset_bootup_gdi_mode() {
    BOOTUP_GDI_MODE.store(0, Ordering::SeqCst);
}

#[cfg(target_arch = "x86")]
fn gdi_ctx_with_stack(stack: *mut usize) -> HookContext {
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
fn gdi_hp(widechar: bool) -> HookParam {
    HookConfig::bootup_gdi(widechar)
        .hook_param(0x400000)
        .expect("bootup_gdi hook_param")
}

#[cfg(target_arch = "x86")]
#[test]
fn text_fun_first_call_stays_silent_and_latches_the_mode() {
    let _guard = BOOTUP_GDI_MODE_TEST_LOCK.lock().unwrap();
    reset_bootup_gdi_mode();

    let mut stack = [0usize; 4];
    stack[2] = 0x1234_0041;
    let context = gdi_ctx_with_stack(stack.as_mut_ptr());
    let hp = gdi_hp(true);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bootup_gdi_text_fun(&context, &hp, &mut buffer, &mut split);

    assert!(buffer.as_bytes().is_empty());
    assert_eq!(BOOTUP_GDI_MODE.load(Ordering::SeqCst), BOOTUP_GDI_MODE_NEW);

    reset_bootup_gdi_mode();

    let mut stack_old = [0usize; 4];
    stack_old[2] = 0x0000_0041;
    let context_old = gdi_ctx_with_stack(stack_old.as_mut_ptr());
    let mut buffer_old = FilterBuffer::default();
    let mut split_old = None;
    bootup_gdi_text_fun(&context_old, &hp, &mut buffer_old, &mut split_old);
    assert!(buffer_old.as_bytes().is_empty());
    assert_eq!(BOOTUP_GDI_MODE.load(Ordering::SeqCst), BOOTUP_GDI_MODE_OLD);

    reset_bootup_gdi_mode();
}

#[cfg(target_arch = "x86")]
#[test]
fn text_fun_old_widechar_reads_the_char_and_the_edx_split() {
    let _guard = BOOTUP_GDI_MODE_TEST_LOCK.lock().unwrap();
    reset_bootup_gdi_mode();
    BOOTUP_GDI_MODE.store(BOOTUP_GDI_MODE_OLD, Ordering::SeqCst);

    let mut stack = [0usize; 4];
    stack[2] = 0x3042;
    let mut context = gdi_ctx_with_stack(stack.as_mut_ptr());
    context.edx = 0x1234;
    let hp = gdi_hp(true);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bootup_gdi_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), 0x3042u16.to_le_bytes());
    assert_eq!(split, Some(0x1234));

    reset_bootup_gdi_mode();
}

#[cfg(target_arch = "x86")]
#[test]
fn text_fun_old_ansi_reads_the_char_and_the_stack_split() {
    let _guard = BOOTUP_GDI_MODE_TEST_LOCK.lock().unwrap();
    reset_bootup_gdi_mode();
    BOOTUP_GDI_MODE.store(BOOTUP_GDI_MODE_OLD, Ordering::SeqCst);

    let mut stack = [0usize; 4];
    stack[1] = 0x5678;
    stack[2] = 0x41;
    let context = gdi_ctx_with_stack(stack.as_mut_ptr());
    let hp = gdi_hp(false);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bootup_gdi_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"A");
    assert_eq!(split, Some(0x5678));

    reset_bootup_gdi_mode();
}

#[cfg(target_arch = "x86")]
#[test]
fn text_fun_new_game_uses_data_indirect_and_the_ebx_split() {
    let _guard = BOOTUP_GDI_MODE_TEST_LOCK.lock().unwrap();
    reset_bootup_gdi_mode();
    BOOTUP_GDI_MODE.store(BOOTUP_GDI_MODE_NEW, Ordering::SeqCst);

    let char_holder: [usize; 1] = [0x3042];
    let mut stack = [0usize; 4];
    stack[3] = char_holder.as_ptr() as usize;
    let mut context = gdi_ctx_with_stack(stack.as_mut_ptr());
    context.ebx = 0x9999;
    let hp = gdi_hp(true);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bootup_gdi_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), 0x3042u16.to_le_bytes());
    assert_eq!(split, Some(0x9999));

    reset_bootup_gdi_mode();
}
