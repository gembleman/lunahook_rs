use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ExportEvidence, ExportSymbol, ScanEvidence, ScanRange};

#[test]
fn detect_matches_vfs_file_pattern() {
    let adapter = SystemAoiAdapter;
    let input_vfs = DetectionEvidence::new(Architecture::X86, vec!["game.vfs"]);
    assert_eq!(adapter.detect(&input_vfs), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["game.dat"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["game.vfs"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_agspatcha_signature() {
    let adapter = SystemAoiAdapter;
    let mut code = vec![0x90; 0x10];
    let sig_bytes = [
        0x8b, 0x44, 0x24, 0x3c, 0x55, 0xe8, 0x11, 0x22, 0x33, 0x44, 0x83, 0xc4, 0x0c, 0xeb, 0x1b,
    ];
    code.extend_from_slice(&sig_bytes);
    code.extend_from_slice(&[0x90; 0x10]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "AgsPatchA");
    assert_eq!(candidates[0].address, 0x00400010);
}

#[test]
fn discover_full_locates_export_hooks() {
    let adapter = SystemAoiAdapter;
    let empty_input = ScanEvidence::new(Architecture::X86, vec![]);
    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![
            ExportSymbol::new("Ags5.dll", "_AgsSpriteCreateText@4", 0x10020000),
            ExportSymbol::new("Ags5.dll", "_AgsSpriteCreateTextEx@4", 0x10025000),
        ],
    );
    let res = adapter.discover_full(&empty_input, Some(&exports));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].config.name, "SystemAoiW");
    assert_eq!(candidates[1].config.name, "SystemAoiExW");
}

fn utf16_units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn ltrim_w_skips_angle_and_bracket_tags_and_ideographic_space() {
    let units = utf16_units("<c1>[name]\u{3000}hello");
    let start = systemaoi_ltrim_w(&units);
    let rest: String = String::from_utf16(&units[start..]).unwrap();
    assert_eq!(rest, "hello");
}

#[test]
fn ltrim_w_is_noop_without_leading_tags() {
    let units = utf16_units("plain");
    assert_eq!(systemaoi_ltrim_w(&units), 0);
}

#[test]
fn w_rebuild_truncates_to_capacity_units() {
    let mut translated = Vec::new();
    for unit in utf16_units("abcdef") {
        translated.extend_from_slice(&unit.to_le_bytes());
    }
    translated.extend_from_slice(&[0, 0]);
    let bytes = systemaoi_w_rebuild(&translated, 3);
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    assert_eq!(units, vec!['a' as u16, 'b' as u16, 'c' as u16, 0]);
}

#[test]
fn discover_full_treats_ags_dll_export_as_ansi_variant() {
    let adapter = SystemAoiAdapter;
    let empty_input = ScanEvidence::new(Architecture::X86, vec![]);
    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol::new(
            "Ags.dll",
            "_AgsSpriteCreateText@4",
            0x10010000,
        )],
    );
    let res = adapter.discover_full(&empty_input, Some(&exports));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "SystemAoiA");
    assert_eq!(candidates[0].address, 0x10010000);
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(crate::params::HookType::EMBED_DYNA_SJIS)
    );
}

#[test]
fn discover_full_ags4_and_ags5_exports_stay_wide() {
    let adapter = SystemAoiAdapter;
    let empty_input = ScanEvidence::new(Architecture::X86, vec![]);
    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![
            ExportSymbol::new("Ags4.dll", "_AgsSpriteCreateText@4", 0x10020000),
            ExportSymbol::new("Ags5.dll", "_AgsSpriteCreateTextEx@4", 0x10025000),
        ],
    );
    let res = adapter.discover_full(&empty_input, Some(&exports));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].config.name, "SystemAoiW");
    assert_eq!(candidates[1].config.name, "SystemAoiExW");
}

#[test]
fn discover_full_sets_dyna_sjis_only_when_agspatcha_signature_absent() {
    let adapter = SystemAoiAdapter;
    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol::new(
            "Ags.dll",
            "_AgsSpriteCreateText@4",
            0x10010000,
        )],
    );

    let mut code = vec![0x90; 0x10];
    let sig_bytes = [
        0x8b, 0x44, 0x24, 0x3c, 0x55, 0xe8, 0x11, 0x22, 0x33, 0x44, 0x83, 0xc4, 0x0c, 0xeb, 0x1b,
    ];
    code.extend_from_slice(&sig_bytes);
    code.extend_from_slice(&[0x90; 0x10]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input_with_sig = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover_full(&input_with_sig, Some(&exports));
    let ansi = res
        .candidates()
        .iter()
        .find(|c| c.config.name == "SystemAoiA")
        .expect("SystemAoiA candidate");
    assert!(
        !ansi
            .config
            .hook_type
            .contains(crate::params::HookType::EMBED_DYNA_SJIS)
    );

    let empty_input = ScanEvidence::new(Architecture::X86, vec![]);
    let res = adapter.discover_full(&empty_input, Some(&exports));
    let ansi = res
        .candidates()
        .iter()
        .find(|c| c.config.name == "SystemAoiA")
        .expect("SystemAoiA candidate");
    assert!(
        ansi.config
            .hook_type
            .contains(crate::params::HookType::EMBED_DYNA_SJIS)
    );
}

fn ansi_bytes(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

#[test]
fn ltrim_a_is_noop_without_leading_tags() {
    let bytes = ansi_bytes("plain");
    assert_eq!(systemaoi_ltrim_a(&bytes), 0);
}

#[test]
fn ltrim_a_skips_angle_tag() {
    let bytes = ansi_bytes("<c1>hello");
    let start = systemaoi_ltrim_a(&bytes);
    assert_eq!(&bytes[start..], b"hello");
}

#[test]
fn ltrim_a_skips_bracket_tag() {
    let bytes = ansi_bytes("[name]hello");
    let start = systemaoi_ltrim_a(&bytes);
    assert_eq!(&bytes[start..], b"hello");
}

#[test]
fn ltrim_a_skips_tag_and_sjis_ideographic_space() {
    let mut bytes = ansi_bytes("<c1>");
    bytes.extend_from_slice(&[0x81, 0x40]);
    bytes.extend_from_slice(b"hello");
    let start = systemaoi_ltrim_a(&bytes);
    assert_eq!(&bytes[start..], b"hello");
}

#[test]
fn ltrim_a_skips_chained_angle_and_bracket_tags() {
    let bytes = ansi_bytes("<a><b>hello");
    let start = systemaoi_ltrim_a(&bytes);
    assert_eq!(&bytes[start..], b"hello");
}

#[test]
fn ltrim_a_stops_at_unterminated_tag() {
    let bytes = ansi_bytes("<taghello");
    assert_eq!(systemaoi_ltrim_a(&bytes), 0);
}

#[test]
fn a_rebuild_copies_and_appends_null_terminator() {
    let translated = b"hello\0".to_vec();
    let bytes = systemaoi_a_rebuild(&translated, 10);
    assert_eq!(bytes, b"hello\0".to_vec());
}

#[test]
fn a_rebuild_truncates_to_capacity() {
    let translated = b"abcdef\0".to_vec();
    let bytes = systemaoi_a_rebuild(&translated, 3);
    assert_eq!(bytes, b"abc\0".to_vec());
}

#[test]
fn a_rebuild_truncates_to_first_null_before_capacity() {
    let mut translated = b"ab".to_vec();
    translated.push(0);
    translated.extend_from_slice(b"garbage");
    let bytes = systemaoi_a_rebuild(&translated, 10);
    assert_eq!(bytes, b"ab\0".to_vec());
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn a_embed_callback_writes_translated_text_after_tag() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    let address = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(address, 0);
    let text = b"<c1>hello\0";
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), address as *mut u8, text.len()) };

    let mut slots = [0usize; 2];
    slots[1] = address;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    let write = systemaoi_a_embed_callback(&HookConfig::systemaoi_a(false), &context, b"world\0")
        .expect("embed result");
    let expected_address = address + b"<c1>".len();
    assert_eq!(
        write.ops,
        vec![EmbedOp::InPlace {
            address: expected_address,
            bytes: b"world\0".to_vec(),
        }]
    );

    unsafe { VirtualFree(address as *mut _, 0, MEM_RELEASE) };
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn a_embed_callback_skips_when_arg_pointer_is_invalid() {
    let mut slots = [0usize; 2];
    slots[1] = usize::MAX;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    assert!(
        systemaoi_a_embed_callback(&HookConfig::systemaoi_a(false), &context, b"world\0").is_none()
    );
}

#[test]
fn dynamic_text_fun_always_sets_split_to_zero() {
    let hp = HookParam::default();
    let mut slots = [0usize; 2];
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();
    let mut split = None;
    let mut buffer = FilterBuffer::new();

    systemaoi_dynamic_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(split, Some(0));
    let _ = &mut slots;
}

#[test]
fn dynamic_text_fun_utf16_trims_leading_marker_and_wide_space() {
    let mut hp = HookParam::default();
    hp.flags |= HookType::CODEC_UTF16;
    let mut text: Vec<u16> = "]\u{3000}hello".encode_utf16().collect();
    text.push(0);

    let mut slots = [0usize; 2];
    slots[1] = text.as_ptr() as usize;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();
    let mut split = None;
    let mut buffer = FilterBuffer::new();

    systemaoi_dynamic_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(split, Some(0));
    assert_eq!(
        buffer.as_utf16().into_owned(),
        "hello".encode_utf16().collect::<Vec<u16>>()
    );
}

#[test]
fn dynamic_text_fun_utf16_leaves_buffer_untouched_without_a_marker() {
    let mut hp = HookParam::default();
    hp.flags |= HookType::CODEC_UTF16;
    let mut text: Vec<u16> = "no markers here".encode_utf16().collect();
    text.push(0);

    let mut slots = [0usize; 2];
    slots[1] = text.as_ptr() as usize;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();
    let mut split = None;
    let mut buffer = FilterBuffer::from_utf16(&"unchanged".encode_utf16().collect::<Vec<u16>>());

    systemaoi_dynamic_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(split, Some(0));
    assert_eq!(
        buffer.as_utf16().into_owned(),
        "unchanged".encode_utf16().collect::<Vec<u16>>()
    );
}

#[test]
fn dynamic_text_fun_ansi_trims_leading_marker_and_sjis_space() {
    let hp = HookParam::default();
    let mut text = b">\x81\x40hello".to_vec();
    text.push(0);

    let mut slots = [0usize; 2];
    slots[1] = text.as_ptr() as usize;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();
    let mut split = None;
    let mut buffer = FilterBuffer::new();

    systemaoi_dynamic_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(split, Some(0));
    assert_eq!(buffer.as_bytes(), b"hello");
}

#[test]
fn trigger_requests_gate_glyph_outline_w_by_version() {
    let below = systemaoi_trigger_requests(GLYPH_TRIGGER_MIN_VERSION - 1);
    assert_eq!(below.len(), 1);
    assert_eq!(below[0].module, DRAWTEXTEXW_MODULE);
    assert_eq!(below[0].function, "DrawTextExW");

    let at_min = systemaoi_trigger_requests(GLYPH_TRIGGER_MIN_VERSION);
    assert_eq!(at_min.len(), 2);
    assert_eq!(at_min[0].function, "DrawTextExW");
    assert_eq!(at_min[1].module, GLYPH_W_MODULE);
    assert_eq!(at_min[1].function, "GetGlyphOutlineW");
}

#[cfg(target_arch = "x86")]
mod systemaoi_dynamic_scan_tests {
    use super::*;

    #[test]
    fn resolve_call_target_dereferences_the_pointer_slot_for_an_indirect_call() {
        let mut memory = vec![0u8; 0x100];
        let base = memory.as_ptr() as usize;
        let k = base + 0x40;
        let slot_address = base + 0x10;
        let target = 0x1234_5678usize;

        memory[k - base - 4..k - base].copy_from_slice(&(slot_address as u32).to_le_bytes());
        memory[slot_address - base..slot_address - base + 4]
            .copy_from_slice(&(target as u32).to_le_bytes());

        assert_eq!(systemaoi_resolve_call_target(k), Some(target));
    }

    #[test]
    fn resolve_call_target_uses_the_short_jump_arithmetic_when_the_dword_probe_is_e8() {
        let mut memory = vec![0u8; 0x100];
        let base = memory.as_ptr() as usize;
        let k = base + 0x40;

        memory[k - base - 5] = 0xe8;

        assert_eq!(systemaoi_resolve_call_target(k), Some(k));
    }

    fn write_ff15_call_site(memory: &mut [u8], base: usize, k: usize, slot_address: usize) {
        memory[k - base - 6] = 0xff;
        memory[k - base - 5] = 0x15;
        memory[k - base - 4..k - base].copy_from_slice(&(slot_address as u32).to_le_bytes());
    }

    #[test]
    fn scan_stack_finds_an_ff15_call_site_and_resolves_the_indirect_target() {
        let mut memory = vec![0u8; 0x1000];
        let base = memory.as_ptr() as usize;
        let stack_slot = base + 0x10;
        let k = base + 0x400;
        let slot_address = base + 0x200;
        let target = base + 0x600;

        write_ff15_call_site(&mut memory, base, k, slot_address);
        memory[slot_address - base..slot_address - base + 4]
            .copy_from_slice(&(target as u32).to_le_bytes());
        memory[stack_slot - base..stack_slot - base + 4].copy_from_slice(&(k as u32).to_le_bytes());

        let low = base;
        let high = base + memory.len();
        let result = systemaoi_scan_stack(stack_slot, low, high);

        assert_eq!(result, SystemAoiScanResult::Found(target));
    }

    #[test]
    fn scan_stack_reports_zero_address_when_the_pointer_slot_is_empty() {
        let mut memory = vec![0u8; 0x1000];
        let base = memory.as_ptr() as usize;
        let stack_slot = base + 0x10;
        let k = base + 0x400;
        let slot_address = base + 0x200;

        write_ff15_call_site(&mut memory, base, k, slot_address);
        memory[stack_slot - base..stack_slot - base + 4].copy_from_slice(&(k as u32).to_le_bytes());

        let low = base;
        let high = base + memory.len();
        let result = systemaoi_scan_stack(stack_slot, low, high);

        assert_eq!(result, SystemAoiScanResult::ZeroAddress);
    }

    #[test]
    fn scan_stack_reports_not_found_when_no_stack_value_falls_in_range() {
        let memory = vec![0u8; 0x1000];
        let base = memory.as_ptr() as usize;
        let stack_slot = base + 0x10;

        let low = base;
        let high = base + memory.len();
        let result = systemaoi_scan_stack(stack_slot, low, high);

        assert_eq!(result, SystemAoiScanResult::NotFound);
    }
}

mod systemaoi_shared_trigger_tests {
    use super::*;
    use crate::install::{arm_trigger, disarm_trigger, run_serial};

    #[test]
    fn done_state_prevents_rearm_and_stops_the_sibling_after_completion() {
        let _serial = run_serial();
        const DRAW_TEXT_EX_W: usize = 0x7fff_a001;
        const GLYPH_OUTLINE_W: usize = 0x7fff_a002;
        arm_trigger(GLYPH_OUTLINE_W, TriggerRearmPolicy::OnMiss, |_| {
            TriggerOutcome::Miss
        });

        let state = SystemAoiTriggerState::new();

        let mut sibling_hook: crate::context::HookContext = unsafe { std::mem::zeroed() };
        let mut sibling_context = DynamicHookContext::new(GLYPH_OUTLINE_W, &mut sibling_hook);
        let sibling_outcome = systemaoi_dynamic_trigger(&mut sibling_context, &state, "SystemAoi2");
        assert_eq!(sibling_outcome, TriggerOutcome::Miss);

        state.complete();
        assert!(!disarm_trigger(GLYPH_OUTLINE_W));

        let mut late_hook: crate::context::HookContext = unsafe { std::mem::zeroed() };
        let mut late_context = DynamicHookContext::new(GLYPH_OUTLINE_W, &mut late_hook);
        let late_outcome = systemaoi_dynamic_trigger(&mut late_context, &state, "SystemAoi2");
        assert_eq!(late_outcome, TriggerOutcome::Miss);
        assert!(late_context.candidates().is_empty());

        let _ = disarm_trigger(DRAW_TEXT_EX_W);
        let _ = disarm_trigger(GLYPH_OUTLINE_W);
    }
}

#[test]
fn ltrim_a_does_not_end_a_tag_inside_a_kana() {
    let bytes = b"[\x83\x5dA]hello";
    assert_eq!(&bytes[systemaoi_ltrim_a(bytes)..], b"hello");
}
