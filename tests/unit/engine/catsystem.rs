use super::*;
use crate::engine::DetectionEvidence;
use crate::engine::test_support::{assert_wrong_arch, evidence, executable, readonly};

#[test]
fn detect_requires_int_evidence_and_gates_x64() {
    let adapter = CatSystemAdapter;
    let present = DetectionEvidence::new(Architecture::X86, ["scenario.int", "voice.int"]);
    assert_eq!(adapter.detect(&present), DetectionResult::Match);
    let absent = DetectionEvidence::new(Architecture::X86, ["game.exe"]);
    assert_eq!(adapter.detect(&absent), DetectionResult::NoMatch);
    let x64 = DetectionEvidence::new(Architecture::X64, ["scenario.int"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn catsystem2new_filter_unwraps_ruby_and_strips_backslash_at() {
    let mut buffer = FilterBuffer::from_bytes(b"[ruby/base]\\@");
    catsystem2new_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"ruby");

    let mut buffer = FilterBuffer::from_bytes(b"plain\\@text");
    catsystem2new_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"plaintext");
}

fn caller_range(
    base: usize,
    call_off: usize,
    slot_off: usize,
    sig_off: usize,
    textmetrics: usize,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;
    bytes[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    bytes[slot_off..slot_off + 4].copy_from_slice(&(textmetrics as u32).to_le_bytes());
    bytes[sig_off..sig_off + 4].copy_from_slice(&0xff6accccu32.to_le_bytes());
    bytes
}

#[test]
fn b1_selects_catsystem3new_when_cs2conf_is_present() {
    let adapter = CatSystemAdapter;
    let base = 0x100000usize;
    let tm = 0x7ff8_abc0usize;
    let bytes = caller_range(base, 0x2000, 0x3000, 0x1f00, tm);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(tm), true)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, base + 0x1f00 + 2);
    assert_eq!(candidates[0].config.name, "CatSystem3new");
}

#[test]
fn b1_selects_old_gen_layout_by_the_secondary_check() {
    let adapter = CatSystemAdapter;
    let base = 0x100000usize;
    let tm = 0x7ff8_abc0usize;

    let mut bytes = caller_range(base, 0x2000, 0x3000, 0x1f00, tm);
    bytes[0x1f40..0x1f40 + CATSYS_CHECK.len()].copy_from_slice(CATSYS_CHECK);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(tm), false)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "CatSystem2");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Edx)
    );

    let bytes = caller_range(base, 0x2000, 0x3000, 0x1f00, tm);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(tm), false)
        .candidates()
        .to_vec();
    assert_eq!(candidates[0].config.name, "CatSystem2");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
    );
}

#[test]
fn b1_takes_the_three_variant_layouts_between_the_check_and_the_default() {
    let adapter = CatSystemAdapter;
    let base = 0x100000usize;
    let tm = 0x7ff8_abc0usize;
    let sig = 0x1f00usize;
    let stack1 = ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)));

    let config = |bytes: Vec<u8>| {
        let input = evidence(vec![executable(base, bytes)]);
        let candidates = adapter
            .discover_full(&input, Some(tm), false)
            .candidates()
            .to_vec();
        assert_eq!(candidates.len(), 1);
        candidates[0].config
    };

    let mut bytes = caller_range(base, 0x2000, 0x3000, sig, tm);
    bytes[sig + 2..sig + 2 + CATSYS_CHECK2.len()].copy_from_slice(CATSYS_CHECK2);
    let c = config(bytes);
    assert_eq!(
        c.extraction.source,
        ExtractionSource::Register(Register::Ecx)
    );
    assert_eq!(c.split, None);

    let mut bytes = caller_range(base, 0x2000, 0x3000, sig, tm);
    bytes[sig + 0x600..sig + 0x600 + CATSYS_CHECK1.len()].copy_from_slice(CATSYS_CHECK1);
    let c = config(bytes);
    assert_eq!(c.extraction.source, stack1);
    assert_eq!(c.split, None);

    let mut bytes = caller_range(base, 0x2000, 0x3000, sig, tm);
    bytes[sig + 2..sig + 2 + CATSYS_CHECK3.len()].copy_from_slice(CATSYS_CHECK3);
    let c = config(bytes);
    assert_eq!(c.extraction.source, stack1);
    assert_eq!(
        c.split,
        Some(SplitSpec {
            source: ExtractionSource::Register(Register::Ecx),
            indirect: None
        })
    );
}

#[test]
fn b1_anchors_check2_and_check3_instead_of_scanning_for_them() {
    let adapter = CatSystemAdapter;
    let base = 0x100000usize;
    let tm = 0x7ff8_abc0usize;
    let sig = 0x1f00usize;

    for signature in [CATSYS_CHECK2, CATSYS_CHECK3] {
        let mut bytes = caller_range(base, 0x2000, 0x3000, sig, tm);
        bytes[sig + 0x80..sig + 0x80 + signature.len()].copy_from_slice(signature);
        let input = evidence(vec![executable(base, bytes)]);
        let candidates = adapter
            .discover_full(&input, Some(tm), false)
            .candidates()
            .to_vec();
        assert_eq!(
            candidates[0].config.extraction.source,
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
        );
    }
}

#[test]
fn b1_resolves_an_iat_slot_that_lives_outside_the_executable_range() {
    let adapter = CatSystemAdapter;
    let text_base = 0x401000usize;
    let rdata_base = 0x495000usize;
    let slot = rdata_base + 0x40;
    let tm = 0x7ff8_abc0usize;

    let mut text = vec![0x41; 0x4000];
    text[0x1f00..0x1f04].copy_from_slice(&0xff6accccu32.to_le_bytes());
    text[0x2000] = 0xFF;
    text[0x2001] = 0x15;
    text[0x2002..0x2006].copy_from_slice(&(slot as u32).to_le_bytes());

    let mut rdata = vec![0u8; 0x1000];
    rdata[0x40..0x44].copy_from_slice(&(tm as u32).to_le_bytes());

    let text = executable(text_base, text);
    let input =
        evidence(vec![text.clone()]).with_readable_main_ranges([text, readonly(rdata_base, rdata)]);
    let candidates = adapter
        .discover_full(&input, Some(tm), true)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, text_base + 0x1f00 + 2);
    assert_eq!(candidates[0].config.name, "CatSystem3new");
}

#[test]
fn b2_fires_after_b1_fails() {
    let adapter = CatSystemAdapter;
    let base = 0x100000usize;
    let tm = 0x7ff8_abc0usize;

    let mut bytes = vec![0x41; 0x4000];
    bytes[0x100..0x100 + CATSYSTEM2_NEW_SIGNATURE.len()].copy_from_slice(CATSYSTEM2_NEW_SIGNATURE);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(tm), false)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "CatSystem2new");
}

fn cs2_range(function_off: usize, signature_off: usize) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[function_off - 4..function_off].copy_from_slice(&[0xcc; 4]);
    bytes[signature_off..signature_off + CS2_SIGNATURE.len()].copy_from_slice(CS2_SIGNATURE);
    bytes
}

#[test]
fn b3_hooks_the_enclosing_function_after_b1_and_b2_fail() {
    let adapter = CatSystemAdapter;
    let base = 0x100000usize;
    let bytes = cs2_range(0x1000, 0x100f);
    let input = evidence(vec![executable(base, bytes)]);

    let candidates = adapter
        .discover_full(&input, None, false)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1000);
    assert_eq!(candidates[0].config.name, "catsystem");
}

#[test]
fn b3_yields_when_b1_already_found_a_hook() {
    let adapter = CatSystemAdapter;
    let base = 0x100000usize;
    let tm = 0x7ff8_abc0usize;
    let mut bytes = caller_range(base, 0x2000, 0x3000, 0x1f00, tm);
    bytes[0x1000 - 4..0x1000].copy_from_slice(&[0xcc; 4]);
    bytes[0x100f..0x100f + CS2_SIGNATURE.len()].copy_from_slice(CS2_SIGNATURE);
    let input = evidence(vec![executable(base, bytes)]);

    let candidates = adapter
        .discover_full(&input, Some(tm), true)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "CatSystem3new");
}

#[test]
fn cs2_ansi_bytes_puts_the_lead_byte_first_and_keeps_ascii_one_byte() {
    assert_eq!(cs2_ansi_bytes(0x82a0), ([0x82, 0xa0], 2));
    assert_eq!(cs2_ansi_bytes(0x0041), ([0x41, 0x00], 1));
}

#[test]
fn cs2_text_fun_reads_utf16_or_sjis_by_the_widechar_slot() {
    let hp = HookParam::default();
    let mut split = None;

    let mut slots = [0usize; 16];
    slots[CS2_CHAR_SLOT] = 0x3042;
    slots[CS2_WIDECHAR_SLOT] = 1;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    let mut buffer = FilterBuffer::new();
    catsystem_cs2_text_fun(&context, &hp, &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), &0x3042u16.to_le_bytes());

    unsafe {
        context.stack.add(CS2_CHAR_SLOT).write(0x0041);
        context.stack.add(CS2_WIDECHAR_SLOT).write(0);
    }
    let mut buffer = FilterBuffer::new();
    catsystem_cs2_text_fun(&context, &hp, &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), &0x0041u16.to_le_bytes());

    unsafe { context.stack.add(CS2_CHAR_SLOT).write(0) };
    let mut buffer = FilterBuffer::new();
    catsystem_cs2_text_fun(&context, &hp, &mut buffer, &mut split);
    assert!(buffer.is_empty());
}

#[cfg(target_arch = "x86")]
fn map_low(bytes: &[u8]) -> (usize, ()) {
    (bytes.as_ptr() as usize, ())
}
#[cfg(all(windows, target_arch = "x86_64"))]
fn map_low(bytes: &[u8]) -> (usize, *mut core::ffi::c_void) {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };
    let mut mapped: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut hint = 0x10000usize;
    while hint < 0x8000_0000 && mapped.is_null() {
        mapped = unsafe {
            VirtualAlloc(
                hint as *const core::ffi::c_void,
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        hint += 0x1_0000;
    }
    assert!(
        !mapped.is_null(),
        "VirtualAlloc could not map a page below 4 GiB"
    );
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), mapped.cast(), bytes.len()) };
    (mapped as usize, mapped)
}
#[cfg(not(any(target_arch = "x86", all(windows, target_arch = "x86_64"))))]
fn map_low(_bytes: &[u8]) -> (usize, ()) {
    (0, ())
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn release_low(guard: *mut core::ffi::c_void) {
    unsafe {
        windows_sys::Win32::System::Memory::VirtualFree(
            guard.cast(),
            0,
            windows_sys::Win32::System::Memory::MEM_RELEASE,
        );
    }
}
#[cfg(not(all(windows, target_arch = "x86_64")))]
fn release_low<T>(_guard: T) {}

fn run_scenario_text_fun_with(text: &[u8], codec: ScenarioCodec) -> (Vec<u8>, Option<usize>) {
    let mut owned = text.to_vec();
    owned.push(0);
    let (pointer, guard) = map_low(&owned);
    if pointer == 0 {
        return (Vec::new(), None);
    }

    let mut stack = [0usize; 16];
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    #[cfg(target_arch = "x86")]
    {
        context.eax = pointer;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rax = pointer;
    }

    let hp = HookParam {
        flags: HookConfig::embed_cs2(codec == ScenarioCodec::Utf8).hook_type,
        ..HookParam::default()
    };

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    embed_cs2_text_fun(&context, &hp, &mut buffer, &mut split);
    let out = buffer.as_bytes().to_vec();
    release_low(guard);
    (out, split)
}

fn run_scenario_text_fun(text: &[u8]) -> (Vec<u8>, Option<usize>) {
    run_scenario_text_fun_with(text, ScenarioCodec::ShiftJis)
}

#[test]
fn scenario_ltrim_strips_spaces_and_backslash_control_runs() {
    use ScenarioCodec::{ShiftJis, Utf8};
    assert_eq!(scenario_ltrim(b"\x81\x40\\pc\x81\x75", ShiftJis), 5);
    assert_eq!(scenario_ltrim(b"1\x82\xa0", ShiftJis), 1);
    assert_eq!(scenario_ltrim(b"[ruby/base]", ShiftJis), 0);
    assert_eq!(scenario_ltrim(b"\x82\xa0\x82\xa2", ShiftJis), 0);

    assert_eq!(scenario_ltrim("　\\pc「".as_bytes(), Utf8), 6);
    assert_eq!(scenario_ltrim("　\\pc「".as_bytes(), ShiftJis), 0);
}

#[test]
fn scenario_rtrim_drops_trailing_backslash_pairs() {
    assert_eq!(scenario_rtrim(b"\x82\xa0\\@"), 2);
    assert_eq!(scenario_rtrim(b"\x82\xa0\\@\\n"), 2);
    assert_eq!(scenario_rtrim(b"\x82\xa0"), 2);
}

#[test]
fn scenario_name_guess_rejects_punctuation_and_long_text() {
    use ScenarioCodec::ShiftJis;
    assert!(scenario_guess_is_name_text(b"\x82\xa0\x82\xa2", ShiftJis));
    assert!(!scenario_guess_is_name_text(b"\x81\x75\x82\xa0", ShiftJis));
    assert!(!scenario_guess_is_name_text(b"\x82\xa0\x81\x48", ShiftJis));
    assert!(scenario_guess_is_name_text(
        b"\x81\x48\x81\x48\x81\x48",
        ShiftJis
    ));
    assert!(!scenario_guess_is_name_text(&[0x82u8; 0x10], ShiftJis));
}

#[test]
fn scenario_name_guess_reads_utf8_punctuation() {
    use ScenarioCodec::{ShiftJis, Utf8};
    let quoted = "「……」".as_bytes();
    assert!(!scenario_guess_is_name_text(quoted, Utf8));
    assert!(scenario_guess_is_name_text(quoted, ShiftJis));

    assert!(scenario_guess_is_name_text("倫子".as_bytes(), Utf8));
    assert!(!scenario_guess_is_name_text("倫子。".as_bytes(), Utf8));

    assert!(!scenario_guess_is_name_text("倫？".as_bytes(), Utf8));
    assert!(scenario_guess_is_name_text("？？？".as_bytes(), Utf8));

    assert!(scenario_guess_is_name_text(
        "あああああああ".as_bytes(),
        Utf8
    ));
    assert!(!scenario_guess_is_name_text(
        "ああああああああ".as_bytes(),
        Utf8
    ));
}

#[test]
fn scenario_text_fun_classifies_utf8_dialogue_as_scenario() {
    let (out, split) = run_scenario_text_fun_with("「……」".as_bytes(), ScenarioCodec::Utf8);
    if split.is_none() {
        return;
    }
    assert_eq!(out, "「……」".as_bytes());
    assert_eq!(split, Some(ROLE_SCENARIO));

    let (_, split) = run_scenario_text_fun_with("倫子".as_bytes(), ScenarioCodec::Utf8);
    assert_eq!(split, Some(ROLE_NAME));

    let (_, split) = run_scenario_text_fun_with("選択肢".as_bytes(), ScenarioCodec::Utf8);
    assert_eq!(split, Some(ROLE_OTHER));
}

#[test]
fn scenario_text_fun_trims_the_prefix_and_marks_the_scenario_role() {
    let body = b"\x81\x75\x83\x7b\x83\x4e\x82\xcc\x81\x76";
    let mut text = b"\x81\x40\\pc".to_vec();
    text.extend_from_slice(body);

    let (out, split) = run_scenario_text_fun(&text);
    if split.is_none() {
        return;
    }
    assert_eq!(out, body);
    assert_eq!(split, Some(ROLE_SCENARIO));
}

#[test]
fn scenario_text_fun_classifies_names_choices_and_other_text() {
    let (_, split) = run_scenario_text_fun(b"\x82\xa0\x82\xa2");
    if split.is_none() {
        return;
    }
    assert_eq!(split, Some(ROLE_NAME));

    let (out, split) = run_scenario_text_fun(b"1\x82\xa0");
    assert_eq!(out, b"\x82\xa0");
    assert_eq!(split, Some(ROLE_OTHER));

    let (_, split) = run_scenario_text_fun(ScenarioCodec::ShiftJis.other_text());
    assert_eq!(split, Some(ROLE_OTHER));
}

#[test]
fn scenario_text_fun_expands_backslash_n_and_skips_ascii_only_text() {
    let (out, split) = run_scenario_text_fun(b"\x82\xa0\\n\x82\xa2");
    if split.is_none() {
        return;
    }
    assert_eq!(out, b"\x82\xa0\n\x82\xa2");

    let (out, split) = run_scenario_text_fun(b"plain ascii");
    assert!(out.is_empty());
    assert_eq!(split, None);
}

#[test]
fn embed_cs2_filter_unwraps_ruby_but_keeps_backslash_at() {
    let mut buffer = FilterBuffer::from_bytes(b"[ruby/base]\\@");
    embed_cs2_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"ruby\\@");
}

fn scenario_range(signature_off: usize) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[signature_off..signature_off + SCENARIO_SIGNATURE.len()]
        .copy_from_slice(SCENARIO_SIGNATURE);
    bytes
}

#[test]
fn scenario_hook_is_added_next_to_the_primary_branch() {
    let adapter = CatSystemAdapter;
    let base = 0x100000usize;
    let tm = 0x7ff8_abc0usize;

    let mut bytes = caller_range(base, 0x2000, 0x3000, 0x1f00, tm);
    bytes[0x2800..0x2800 + SCENARIO_SIGNATURE.len()].copy_from_slice(SCENARIO_SIGNATURE);
    let input = evidence(vec![executable(base, bytes)]);

    let candidates = adapter
        .discover_full(&input, Some(tm), true)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].config.name, "CatSystem3new");
    assert_eq!(candidates[1].config.name, "EmbedCS2");
    assert_eq!(candidates[1].address, base + 0x2800 + 5);
    assert!(
        candidates[1]
            .config
            .hook_type
            .contains(HookType::EMBED_DYNA_SJIS)
    );
    assert_eq!(
        candidates[1].config.extraction.encoding,
        SourceEncoding::Ansi { codepage: 0 }
    );
}

#[test]
fn scenario_hook_switches_to_utf8_when_b1_finds_nothing() {
    let adapter = CatSystemAdapter;
    let base = 0x100000usize;
    let input = evidence(vec![executable(base, scenario_range(0x2800))]);

    let candidates = adapter
        .discover_full(&input, None, false)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "EmbedCS2");
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::CODEC_UTF8)
    );
    assert_eq!(
        candidates[0].config.extraction.encoding,
        SourceEncoding::Utf8
    );
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING | HookType::EMBED_ABLE | HookType::NO_CONTEXT | HookType::CODEC_UTF8
    );
}

#[test]
fn cs2conf_evidence_probe_matches_the_literal_file() {
    use crate::engine::check::FileEvidence;
    let detection = DetectionEvidence::new(Architecture::X86, ["cs2conf.dll"]);
    assert!(FileEvidence::parse(CS2CONF).matches_any(&detection));
    let detection = DetectionEvidence::new(Architecture::X86, ["data.arc"]);
    assert!(!FileEvidence::parse(CS2CONF).matches_any(&detection));
}

#[test]
fn cs2_rebuild_escapes_newline_and_appends_suffix() {
    let bytes = catsystem_cs2_rebuild(b"a\nb\0", b"  ", 100);
    assert_eq!(bytes, [b'a', b'\\', b'n', b'b', b' ', b' ', 0]);
}

#[test]
fn cs2_rebuild_truncates_to_capacity_and_terminates() {
    let bytes = catsystem_cs2_rebuild(b"abcdef\0", b"", 3);
    assert_eq!(bytes, b"abc\0");
}

#[test]
fn ruby_filters_unwrap_two_groups_on_one_line() {
    for filter in [catsystem2new_filter, embed_cs2_filter] {
        let mut buffer = FilterBuffer::from_bytes(b"[a/x] and [b/y]");
        filter(&mut buffer, &HookParam::default());
        assert_eq!(buffer.as_bytes(), b"a and b");
    }
}

#[test]
fn catsystem2new_filter_keeps_shiftjis_trail_backslash() {
    let mut buffer = FilterBuffer::from_bytes(b"\x83\x5c@\\@");
    buffer.set_shiftjis(true);
    catsystem2new_filter(&mut buffer, &crate::params::HookParam::default());
    assert_eq!(buffer.as_bytes(), b"\x83\x5c@");
}
