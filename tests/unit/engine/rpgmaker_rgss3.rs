use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

#[test]
fn rgss3_detect_requires_archive_and_system_dll() {
    let a = RpgMakerRgss3Adapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["Game.rgss3a", "System/RGSS3e.dll"]);
    assert_eq!(a.detect(&ok), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["Game.rgss3a"]);
    assert_eq!(a.detect(&partial), DetectionResult::NoMatch);
    assert!(!a.is_engine_certain());
}

#[test]
fn rgss300_detect_requires_either_system_dll() {
    let a = RpgMakerRgss300Adapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["System/RGSS300.dll"]);
    assert_eq!(a.detect(&ok), DetectionResult::Match);
    let ok2 = DetectionEvidence::new(Architecture::X86, vec!["System/RGSS301.dll"]);
    assert_eq!(a.detect(&ok2), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X86, vec!["system.dll"]);
    assert_eq!(a.detect(&miss), DetectionResult::NoMatch);
}

#[test]
fn rgss300_trigger_request_targets_get_glyph_outline_w() {
    let request = rgss300_trigger_request();
    assert_eq!(request.module, GLYPH_W_MODULE);
    assert_eq!(request.function, GLYPH_W_SYMBOL);
    assert_eq!(request.function, "GetGlyphOutlineW");
}

mod rgss300_glyph_trigger {
    use super::*;
    use crate::context::HookContext;

    fn align_up(value: usize, align: usize) -> usize {
        (value + align - 1) & !(align - 1)
    }

    fn synthetic_function_boundary() -> (Vec<u8>, usize, usize) {
        let mut memory = vec![0u8; 0x900];
        let base = memory.as_ptr() as usize;
        let func_start = align_up(base + 0x810, 16);
        let marker_offset = func_start - 4 - base;
        memory[marker_offset..marker_offset + 4].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
        let return_address = func_start + 8;
        (memory, return_address, func_start)
    }

    fn context_with_retaddr(retaddr_slot: &mut usize) -> HookContext {
        let mut hook: HookContext = unsafe { std::mem::zeroed() };
        hook.stack = retaddr_slot as *mut usize;
        hook
    }

    #[test]
    fn installs_candidate_when_enclosing_function_is_found() {
        let (_memory, return_address, func_start) = synthetic_function_boundary();
        let mut retaddr_slot = return_address;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = rgss300_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Matched);
        let candidates = context.candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address, func_start);
        assert_eq!(candidates[0].config.name, "RGSS30x.dll");
    }

    #[test]
    fn misses_when_no_enclosing_function_boundary_exists() {
        let memory = vec![0u8; 0x900];
        let base = memory.as_ptr() as usize;
        let return_address = base + 0x850;
        let mut retaddr_slot = return_address;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = rgss300_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }
}

#[test]
fn trim_rgss3_leaves_pure_japanese_text_untouched() {
    let text: Vec<u16> = "こんにちは".encode_utf16().collect();
    let (prefix, core, suffix) = trim_rgss3(&text);
    assert!(prefix.is_empty());
    assert_eq!(core, text);
    assert!(suffix.is_empty());
}

#[test]
fn trim_rgss3_strips_ascii_prefix_and_suffix() {
    let text: Vec<u16> = "  Aこんにちはx1".encode_utf16().collect();
    let (prefix, core, suffix) = trim_rgss3(&text);
    assert_eq!(prefix, "  A".encode_utf16().collect::<Vec<u16>>());
    assert_eq!(core, "こんにちは".encode_utf16().collect::<Vec<u16>>());
    assert_eq!(suffix, "x1".encode_utf16().collect::<Vec<u16>>());
}

#[test]
fn trim_rgss3_treats_fullwidth_space_as_trimmable() {
    let text: Vec<u16> = "\u{3000}こんにちは\u{3000}".encode_utf16().collect();
    let (prefix, core, suffix) = trim_rgss3(&text);
    assert_eq!(prefix, vec![0x3000]);
    assert_eq!(core, "こんにちは".encode_utf16().collect::<Vec<u16>>());
    assert_eq!(suffix, vec![0x3000]);
}

#[test]
fn trim_rgss3_handles_all_ascii_text_by_trimming_to_empty_core() {
    let text: Vec<u16> = "abc".encode_utf16().collect();
    let (prefix, core, suffix) = trim_rgss3(&text);
    assert_eq!(prefix, text);
    assert!(core.is_empty());
    assert!(suffix.is_empty());
}

#[test]
fn trim_rgss3_handles_empty_input() {
    let (prefix, core, suffix) = trim_rgss3(&[]);
    assert!(prefix.is_empty());
    assert!(core.is_empty());
    assert!(suffix.is_empty());
}

#[test]
fn range_is_rgss3_module_matches_versioned_names_case_insensitively() {
    let matching = ScanRange::new(0x1000, vec![0u8; 0x10], true)
        .unwrap()
        .with_module_base("System/rgss302.DLL", 0x1000);
    assert!(range_is_rgss3_module(&matching));

    let other = ScanRange::new(0x1000, vec![0u8; 0x10], true)
        .unwrap()
        .with_module_base("RGSS3.exe", 0x1000);
    assert!(!range_is_rgss3_module(&other));

    let unrelated = ScanRange::new(0x1000, vec![0u8; 0x10], true)
        .unwrap()
        .with_module_base("OtherRGSS3.dll", 0x1000);
    assert!(!range_is_rgss3_module(&unrelated));

    let untagged = ScanRange::new(0x1000, vec![0u8; 0x10], true).unwrap();
    assert!(!range_is_rgss3_module(&untagged));
}

#[test]
fn merged_rgss3_ranges_concatenates_contiguous_executable_pages_and_stops_at_gap() {
    let module_base = 0x2000_0000usize;
    let page = 0x1000usize;
    let r1 = ScanRange::new(module_base + page, vec![0xaau8; page], true)
        .unwrap()
        .with_module_base("RGSS302.dll", module_base);
    let r2 = ScanRange::new(module_base + 2 * page, vec![0xbbu8; page], true)
        .unwrap()
        .with_module_base("RGSS302.dll", module_base);
    let r3 = ScanRange::new(module_base + 3 * page, vec![0xccu8; page], false)
        .unwrap()
        .with_module_base("RGSS302.dll", module_base);
    let input = ScanEvidence::new(Architecture::X86, vec![r3, r1, r2]);
    let merged = merged_rgss3_ranges(&input);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].base, module_base + page);
    assert_eq!(merged[0].bytes.len(), 2 * page);
    assert!(merged[0].bytes.iter().take(page).all(|&b| b == 0xaa));
    assert!(merged[0].bytes.iter().skip(page).all(|&b| b == 0xbb));
}

#[test]
fn merged_rgss3_ranges_ignores_other_modules() {
    let r1 = ScanRange::new(0x1000, vec![0x90u8; 0x100], true)
        .unwrap()
        .with_module_base("OtherModule.dll", 0x1000);
    let input = ScanEvidence::new(Architecture::X86, vec![r1]);
    assert!(merged_rgss3_ranges(&input).is_empty());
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

fn rgss3_scenario_range(module_base: usize) -> (ScanRange, usize) {
    let base = module_base + 0x1000;
    let mut bytes = vec![0x41u8; 0x1000];
    let sig = crate::discovery::BytePattern::must_parse(SIG_RGSS3_SCENARIO)
        .bytes()
        .to_vec();
    boundary_and_sig(&mut bytes, 0x100, &sig);
    let func_addr = base + 0x100;
    place_near_call(&mut bytes, base, 0x800, func_addr);
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module_base("System/RGSS301.dll", module_base);
    (range, base)
}

#[test]
fn discover_finds_scenario_hook_pair_in_tagged_module_range() {
    let (range, base) = rgss3_scenario_range(0x1000_0000);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = RpgMakerRgss3Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x800);
    assert_eq!(candidates[0].config.name, "EmbedRGSS3");
    assert_eq!(candidates[1].address, base + 0x805);
    assert_eq!(candidates[1].config.name, "EmbedRGSS3");

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert_eq!(
        candidates[0].config.embed_hook_font(),
        crate::embed::HookFontType::F_GET_GLYPH_OUTLINE_W
    );
    assert_eq!(
        candidates[1].config.embed_hook_font(),
        crate::embed::HookFontType::F_GET_GLYPH_OUTLINE_W
    );
}

#[test]
fn discover_ignores_signature_in_untagged_or_unrelated_module_range() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41u8; 0x1000];
    let sig = crate::discovery::BytePattern::must_parse(SIG_RGSS3_SCENARIO)
        .bytes()
        .to_vec();
    boundary_and_sig(&mut bytes, 0x100, &sig);
    place_near_call(&mut bytes, base, 0x800, base + 0x100);
    let untagged = ScanRange::new(base, bytes.clone(), true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![untagged]);
    assert_eq!(
        RpgMakerRgss3Adapter.discover(&input),
        DiscoveryResult::NoMatch
    );

    let other = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module_base("OtherModule.dll", base);
    let input2 = ScanEvidence::new(Architecture::X86, vec![other]);
    assert_eq!(
        RpgMakerRgss3Adapter.discover(&input2),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_no_match_when_signature_absent() {
    let module_base = 0x1000_0000usize;
    let base = module_base + 0x1000;
    let bytes = vec![0x90u8; 0x1000];
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module_base("RGSS303.dll", module_base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        RpgMakerRgss3Adapter.discover(&input),
        DiscoveryResult::NoMatch
    );
}

static RGSS3_STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn reset_rgss3_state() {
    RGSS3_RESTORE.restore();
    if let Ok(mut set) = RGSS3_TRANSLATED_TEXTS.lock() {
        set.clear();
    }
    RGSS3_CHOICE_FUNCTION_ADDRESS.store(0, Ordering::Relaxed);
}

fn context_with_stack(stack: *mut usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

struct RgssArgument {
    _type_value: Box<u32>,
    _text: Vec<u8>,
    arg: Vec<u8>,
}

impl RgssArgument {
    fn address(&self) -> usize {
        self.arg.as_ptr() as usize
    }
}

fn make_rgss3_argument(text_utf8: &[u8]) -> RgssArgument {
    let type_value: Box<u32> = Box::new(1);
    let type_addr = &*type_value as *const u32 as usize;

    let mut text = text_utf8.to_vec();
    text.push(0);
    let text_addr = text.as_ptr() as usize;

    let ptr_size = std::mem::size_of::<usize>();
    let mut arg = vec![0u8; ptr_size * 4];
    arg[0..ptr_size].copy_from_slice(&type_addr.to_ne_bytes());
    arg[ARG_SIZE_OFFSET..ARG_SIZE_OFFSET + ptr_size]
        .copy_from_slice(&text_utf8.len().to_ne_bytes());
    arg[ARG_TEXT_OFFSET..ARG_TEXT_OFFSET + ptr_size].copy_from_slice(&text_addr.to_ne_bytes());

    RgssArgument {
        _type_value: type_value,
        _text: text,
        arg,
    }
}

fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

#[test]
fn hook_before_fills_buffer_with_trimmed_core() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let argument = make_rgss3_argument("\u{3000}こんにちは\u{3000}".as_bytes());
    let mut stack = [argument.address()];
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rgss3_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), utf16_bytes("こんにちは"));
}

#[test]
fn hook_before_skips_all_ascii_argument() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let argument = make_rgss3_argument(b"Hello World");
    let mut stack = [argument.address()];
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    rgss3_hook_before(&context, &HookParam::default(), &mut buffer, &mut None);
    assert!(buffer.as_bytes().is_empty());
}

#[test]
fn hook_before_skips_argument_at_or_over_max_size() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let text = "あ".repeat(500);
    assert_eq!(text.len(), ARG_MAX_SIZE);
    let argument = make_rgss3_argument(text.as_bytes());
    let mut stack = [argument.address()];
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    rgss3_hook_before(&context, &HookParam::default(), &mut buffer, &mut None);
    assert!(buffer.as_bytes().is_empty());
}

#[test]
fn hook_before_skips_text_already_known_as_a_translation_output() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let core: Vec<u16> = "こんにちは".encode_utf16().collect();
    rgss3_remember_translation(&core);

    let argument = make_rgss3_argument("こんにちは".as_bytes());
    let mut stack = [argument.address()];
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    rgss3_hook_before(&context, &HookParam::default(), &mut buffer, &mut None);
    assert!(buffer.as_bytes().is_empty());

    reset_rgss3_state();
}

#[test]
fn embed_callback_builds_size_and_pointer_ops_for_new_translation() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let argument = make_rgss3_argument("こんにちは".as_bytes());
    let mut stack = [argument.address()];
    let context = context_with_stack(stack.as_mut_ptr());

    let translated_units: Vec<u16> = "안녕하세요".encode_utf16().collect();
    let mut translated: Vec<u8> = translated_units
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_before();
    let write = rgss3_embed_callback(&config, &context, &translated).expect("embed op");

    let expected_text = String::from_utf16(&translated_units).unwrap().into_bytes();
    let mut expected_buffer = expected_text.clone();
    expected_buffer.push(0);
    assert_eq!(
        write.ops,
        vec![
            EmbedOp::InPlace {
                address: argument.address() + ARG_SIZE_OFFSET,
                bytes: expected_text.len().to_ne_bytes().to_vec(),
            },
            EmbedOp::PointerToMemory {
                slot_address: argument.address() + ARG_TEXT_OFFSET,
                buffer: expected_buffer,
            },
        ]
    );

    reset_rgss3_state();
}

#[test]
fn embed_callback_returns_none_when_translation_matches_source() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let argument = make_rgss3_argument("こんにちは".as_bytes());
    let mut stack = [argument.address()];
    let context = context_with_stack(stack.as_mut_ptr());

    let mut translated = utf16_bytes("こんにちは");
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_before();
    assert!(rgss3_embed_callback(&config, &context, &translated).is_none());
}

#[test]
fn embed_callback_saves_original_fields_and_hook_after_restores_them() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let mut argument = make_rgss3_argument("こんにちは".as_bytes());
    let original_tail = argument.arg[ARG_SIZE_OFFSET..].to_vec();

    let mut stack = [argument.address()];
    let context = context_with_stack(stack.as_mut_ptr());

    let translated_units: Vec<u16> = "안녕".encode_utf16().collect();
    let mut translated: Vec<u8> = translated_units
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_before();
    let write = rgss3_embed_callback(&config, &context, &translated).expect("embed op");

    let arg_address = argument.address();
    for op in &write.ops {
        match op {
            EmbedOp::InPlace { address, bytes } => {
                let idx = address - arg_address;
                argument.arg[idx..idx + bytes.len()].copy_from_slice(bytes);
            }
            EmbedOp::PointerToMemory { slot_address, .. } => {
                let idx = slot_address - arg_address;
                let width = std::mem::size_of::<usize>();
                argument.arg[idx..idx + width].copy_from_slice(&0xdead_beefusize.to_ne_bytes());
            }
            other => panic!("unexpected op: {other:?}"),
        }
    }
    assert_ne!(&argument.arg[ARG_SIZE_OFFSET..], original_tail.as_slice());

    rgss3_hook_after(
        &context,
        &HookParam::default(),
        &mut FilterBuffer::default(),
        &mut None,
    );
    assert_eq!(&argument.arg[ARG_SIZE_OFFSET..], original_tail.as_slice());

    reset_rgss3_state();
}

#[test]
fn embed_callback_returns_none_when_argument_address_unreadable() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let mut stack = [4usize];
    let context = context_with_stack(stack.as_mut_ptr());
    let config = HookConfig::embed_rgss3_before();
    assert!(rgss3_embed_callback(&config, &context, b"a\0").is_none());
}

fn rgss3_choice_range(module_base: usize, sig_offset: usize) -> (ScanRange, usize) {
    let base = module_base + 0x1000;
    let mut bytes = vec![0x41u8; 0x1000];
    let sig = crate::discovery::BytePattern::must_parse(SIG_RGSS3_CHOICE)
        .bytes()
        .to_vec();
    boundary_and_sig(&mut bytes, sig_offset, &sig);
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module_base("System/RGSS301.dll", module_base);
    (range, base)
}

#[test]
fn strategy_choice_finds_hook_at_enclosing_function_start() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let (range, base) = rgss3_choice_range(0x1000_0000, 0x200);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = strategy_choice(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200);
    assert_eq!(candidates[0].config.name, "EmbedRGSS3Choice");
    assert_eq!(
        RGSS3_CHOICE_FUNCTION_ADDRESS.load(Ordering::Relaxed),
        base + 0x200
    );

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert_eq!(
        candidates[0].config.embed_hook_font(),
        crate::embed::HookFontType::F_GET_GLYPH_OUTLINE_W
    );

    reset_rgss3_state();
}

#[test]
fn strategy_choice_no_match_when_signature_absent() {
    let module_base = 0x1000_0000usize;
    let base = module_base + 0x1000;
    let bytes = vec![0x41u8; 0x1000];
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module_base("System/RGSS301.dll", module_base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(strategy_choice(&input), DiscoveryResult::NoMatch);
}

#[test]
fn discover_appends_choice_candidate_only_when_scenario_signature_present() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let module_base = 0x1000_0000usize;
    let base = module_base + 0x1000;
    let mut bytes = vec![0x41u8; 0x1000];
    let scenario_sig = crate::discovery::BytePattern::must_parse(SIG_RGSS3_SCENARIO)
        .bytes()
        .to_vec();
    boundary_and_sig(&mut bytes, 0x100, &scenario_sig);
    place_near_call(&mut bytes, base, 0x800, base + 0x100);
    let choice_sig = crate::discovery::BytePattern::must_parse(SIG_RGSS3_CHOICE)
        .bytes()
        .to_vec();
    boundary_and_sig(&mut bytes, 0x200, &choice_sig);
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module_base("System/RGSS301.dll", module_base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = RpgMakerRgss3Adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 3);
    assert_eq!(candidates[0].config.name, "EmbedRGSS3");
    assert_eq!(candidates[1].config.name, "EmbedRGSS3");
    assert_eq!(candidates[2].address, base + 0x200);
    assert_eq!(candidates[2].config.name, "EmbedRGSS3Choice");

    reset_rgss3_state();
}

#[test]
fn discover_ignores_choice_signature_when_scenario_signature_absent() {
    let (range, _base) = rgss3_choice_range(0x1000_0000, 0x200);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        RpgMakerRgss3Adapter.discover(&input),
        DiscoveryResult::NoMatch
    );
}

struct ChoiceArgument {
    _text: Vec<u8>,
    arg: Vec<u8>,
}

impl ChoiceArgument {
    fn address(&self) -> usize {
        self.arg.as_ptr() as usize
    }

    fn text_addr(&self) -> usize {
        self._text.as_ptr() as usize
    }
}

fn make_choice_argument(text_utf8: &[u8]) -> ChoiceArgument {
    let mut text = text_utf8.to_vec();
    text.push(0);
    let text_addr = text.as_ptr() as usize;

    let ptr_size = std::mem::size_of::<usize>();
    let mut arg = vec![0u8; ptr_size * 4];
    arg[CHOICE_ARG_TEXT_OFFSET..CHOICE_ARG_TEXT_OFFSET + ptr_size]
        .copy_from_slice(&text_addr.to_ne_bytes());

    ChoiceArgument { _text: text, arg }
}

fn stack_with_choice_arg(arg_address: usize) -> [usize; 3] {
    [0, 0, arg_address]
}

#[test]
fn choice_hook_before_fills_buffer_and_sets_other_role() {
    let argument = make_choice_argument("こんにちは".as_bytes());
    let mut stack = stack_with_choice_arg(argument.address());
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rgss3_choice_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), utf16_bytes("こんにちは"));
    assert_eq!(split, Some(RGSS3_CHOICE_ROLE_OTHER));
}

#[test]
fn choice_hook_before_does_not_filter_all_ascii_text() {
    let argument = make_choice_argument(b"Hello");
    let mut stack = stack_with_choice_arg(argument.address());
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rgss3_choice_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), utf16_bytes("Hello"));
}

#[test]
fn choice_hook_before_sets_role_even_when_argument_invalid() {
    let mut stack = stack_with_choice_arg(0);
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rgss3_choice_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.as_bytes().is_empty());
    assert_eq!(split, Some(RGSS3_CHOICE_ROLE_OTHER));
}

#[test]
fn choice_embed_callback_writes_exact_bytes_for_shorter_translation() {
    let argument = make_choice_argument("こんにちは".as_bytes());
    let mut stack = stack_with_choice_arg(argument.address());
    let context = context_with_stack(stack.as_mut_ptr());

    let translated_units: Vec<u16> = "안녕".encode_utf16().collect();
    let mut translated: Vec<u8> = translated_units
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_choice();
    let write = rgss3_choice_embed_callback(&config, &context, &translated).expect("embed op");

    let mut expected_bytes = String::from_utf16(&translated_units).unwrap().into_bytes();
    expected_bytes.push(0);
    assert_eq!(
        write.ops,
        vec![EmbedOp::InPlace {
            address: argument.text_addr(),
            bytes: expected_bytes,
        }]
    );
}

#[test]
fn choice_embed_callback_truncates_longer_translation_to_original_length() {
    let original = "こんにちは";
    let argument = make_choice_argument(original.as_bytes());
    let mut stack = stack_with_choice_arg(argument.address());
    let context = context_with_stack(stack.as_mut_ptr());

    let translated_units: Vec<u16> = "안녕하세요 반갑습니다".encode_utf16().collect();
    let mut translated: Vec<u8> = translated_units
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_choice();
    let write = rgss3_choice_embed_callback(&config, &context, &translated).expect("embed op");

    let original_len = original.len();
    match &write.ops[..] {
        [EmbedOp::InPlace { address, bytes }] => {
            assert_eq!(*address, argument.text_addr());
            assert!(bytes.len() <= original_len + 1);
            assert_eq!(bytes.last(), Some(&0));
        }
        other => panic!("unexpected ops: {other:?}"),
    }
}

#[test]
fn choice_embed_callback_returns_none_when_translation_matches_source() {
    let argument = make_choice_argument("こんにちは".as_bytes());
    let mut stack = stack_with_choice_arg(argument.address());
    let context = context_with_stack(stack.as_mut_ptr());

    let mut translated = utf16_bytes("こんにちは");
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_choice();
    assert!(rgss3_choice_embed_callback(&config, &context, &translated).is_none());
}

#[test]
fn choice_embed_callback_returns_none_when_argument_address_unreadable() {
    let mut stack = stack_with_choice_arg(4);
    let context = context_with_stack(stack.as_mut_ptr());
    let config = HookConfig::embed_rgss3_choice();
    assert!(rgss3_choice_embed_callback(&config, &context, b"a\0").is_none());
}

fn rgss3_other_range(module_base: usize, target: usize) -> (ScanRange, usize, usize) {
    let base = module_base + 0x1000;
    let mut bytes = vec![0x41u8; 0x4000];
    let slot_addr = base + 0x1300;

    bytes[0x1100] = 0xff;
    bytes[0x1101] = 0x15;
    bytes[0x1102..0x1106].copy_from_slice(&(slot_addr as u32).to_le_bytes());
    bytes[0x1300..0x1304].copy_from_slice(&(target as u32).to_le_bytes());

    bytes[0x1060..0x1062].copy_from_slice(&[0xcc, 0xcc]);

    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module_base("System/RGSS301.dll", module_base);
    let expected_addr = base + 0x1062;
    (range, base, expected_addr)
}

#[test]
fn strategy_other_finds_caller_of_glyph_outline_w() {
    let target = 0x7f00_5566usize;
    let (range, _base, expected_addr) = rgss3_other_range(0x1000_0000, target);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = strategy_other(&input, Some(target));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, expected_addr);
    assert_eq!(candidates[0].config.name, "EmbedRGSS3Other");

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert_eq!(
        candidates[0].config.embed_hook_font(),
        crate::embed::HookFontType::F_GET_GLYPH_OUTLINE_W
    );
}

#[test]
fn strategy_other_no_match_when_glyph_w_addr_missing() {
    let target = 0x7f00_5566usize;
    let (range, _base, _expected_addr) = rgss3_other_range(0x1000_0000, target);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(strategy_other(&input, None), DiscoveryResult::NoMatch);
}

#[test]
fn strategy_other_no_match_when_call_site_absent() {
    let target = 0x7f00_5566usize;
    let module_base = 0x1000_0000usize;
    let base = module_base + 0x1000;
    let bytes = vec![0x41u8; 0x4000];
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module_base("System/RGSS301.dll", module_base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        strategy_other(&input, Some(target)),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_with_export_appends_other_candidate_only_when_scenario_and_glyph_present() {
    let target = 0x7f00_5566usize;
    let module_base = 0x1000_0000usize;
    let base = module_base + 0x1000;
    let mut bytes = vec![0x41u8; 0x4000];
    let scenario_sig = crate::discovery::BytePattern::must_parse(SIG_RGSS3_SCENARIO)
        .bytes()
        .to_vec();
    boundary_and_sig(&mut bytes, 0x100, &scenario_sig);
    place_near_call(&mut bytes, base, 0x800, base + 0x100);

    let slot_addr = base + 0x1300;
    bytes[0x1100] = 0xff;
    bytes[0x1101] = 0x15;
    bytes[0x1102..0x1106].copy_from_slice(&(slot_addr as u32).to_le_bytes());
    bytes[0x1300..0x1304].copy_from_slice(&(target as u32).to_le_bytes());
    bytes[0x1060..0x1062].copy_from_slice(&[0xcc, 0xcc]);
    let expected_other_addr = base + 0x1062;

    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module_base("System/RGSS301.dll", module_base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = RpgMakerRgss3Adapter.discover_with_export(&input, Some(target));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 3);
    assert_eq!(candidates[0].config.name, "EmbedRGSS3");
    assert_eq!(candidates[1].config.name, "EmbedRGSS3");
    assert_eq!(candidates[2].address, expected_other_addr);
    assert_eq!(candidates[2].config.name, "EmbedRGSS3Other");
}

#[test]
fn discover_with_export_ignores_other_when_scenario_signature_absent() {
    let target = 0x7f00_5566usize;
    let (range, _base, _expected_addr) = rgss3_other_range(0x1000_0000, target);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        RpgMakerRgss3Adapter.discover_with_export(&input, Some(target)),
        DiscoveryResult::NoMatch
    );
}

fn wide_null_terminated(text: &str) -> Vec<u16> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    units
}

fn stack_with_other_args(retaddr: usize, text_addr: usize) -> [usize; 2] {
    [retaddr, text_addr]
}

#[test]
fn other_hook_before_fills_buffer_and_sets_other_role_when_choice_absent() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let text = wide_null_terminated("こんにちは");
    let text_addr = text.as_ptr() as usize;
    let mut stack = stack_with_other_args(0x0040_1234, text_addr);
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rgss3_other_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(RGSS3_CHOICE_ROLE_OTHER));
    assert_eq!(buffer.as_bytes(), utf16_bytes("こんにちは"));

    reset_rgss3_state();
}

#[test]
fn other_hook_before_skips_null_or_empty_text() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let mut stack = stack_with_other_args(0x0040_1234, 0);
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rgss3_other_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(RGSS3_CHOICE_ROLE_OTHER));
    assert!(buffer.as_bytes().is_empty());

    let empty = wide_null_terminated("");
    let mut stack2 = stack_with_other_args(0x0040_1234, empty.as_ptr() as usize);
    let context2 = context_with_stack(stack2.as_mut_ptr());
    let mut buffer2 = FilterBuffer::default();
    rgss3_other_hook_before(&context2, &HookParam::default(), &mut buffer2, &mut None);
    assert!(buffer2.as_bytes().is_empty());

    reset_rgss3_state();
}

#[test]
fn other_hook_before_skips_single_character_text() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let text = wide_null_terminated("A");
    let mut stack = stack_with_other_args(0x0040_1234, text.as_ptr() as usize);
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    rgss3_other_hook_before(&context, &HookParam::default(), &mut buffer, &mut None);
    assert!(buffer.as_bytes().is_empty());

    reset_rgss3_state();
}

#[test]
fn other_hook_before_skips_when_retaddr_inside_choice_function() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();
    let function_address = 0x5000_1000usize;
    RGSS3_CHOICE_FUNCTION_ADDRESS.store(function_address, Ordering::Relaxed);

    let text = wide_null_terminated("こんにちは");
    let mut stack = stack_with_other_args(function_address + 0x50, text.as_ptr() as usize);
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    rgss3_other_hook_before(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(RGSS3_CHOICE_ROLE_OTHER));
    assert!(buffer.as_bytes().is_empty());

    reset_rgss3_state();
}

#[test]
fn other_hook_before_fills_buffer_when_retaddr_outside_choice_function() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();
    let function_address = 0x5000_1000usize;
    RGSS3_CHOICE_FUNCTION_ADDRESS.store(function_address, Ordering::Relaxed);

    let text = wide_null_terminated("こんにちは");
    let mut stack = stack_with_other_args(function_address + 0x1000, text.as_ptr() as usize);
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    rgss3_other_hook_before(&context, &HookParam::default(), &mut buffer, &mut None);
    assert_eq!(buffer.as_bytes(), utf16_bytes("こんにちは"));

    reset_rgss3_state();
}

#[test]
fn other_embed_callback_writes_wide_bytes_for_new_translation() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let text = wide_null_terminated("こんにちは");
    let text_addr = text.as_ptr() as usize;
    let mut stack = stack_with_other_args(0x0040_1234, text_addr);
    let context = context_with_stack(stack.as_mut_ptr());

    let translated_units: Vec<u16> = "안녕".encode_utf16().collect();
    let mut translated: Vec<u8> = translated_units
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_other();
    let write = rgss3_other_embed_callback(&config, &context, &translated).expect("embed op");

    let mut expected_bytes: Vec<u8> = translated_units
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    expected_bytes.extend_from_slice(&[0, 0]);
    assert_eq!(
        write.ops,
        vec![EmbedOp::InPlace {
            address: text_addr,
            bytes: expected_bytes,
        }]
    );

    reset_rgss3_state();
}

#[test]
fn other_embed_callback_truncates_longer_translation_to_original_unit_length() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let original = "こんにちは";
    let text = wide_null_terminated(original);
    let original_units = original.encode_utf16().count();
    let text_addr = text.as_ptr() as usize;
    let mut stack = stack_with_other_args(0x0040_1234, text_addr);
    let context = context_with_stack(stack.as_mut_ptr());

    let translated_units: Vec<u16> = "안녕하세요 반갑습니다".encode_utf16().collect();
    let mut translated: Vec<u8> = translated_units
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_other();
    let write = rgss3_other_embed_callback(&config, &context, &translated).expect("embed op");
    match &write.ops[..] {
        [EmbedOp::InPlace { address, bytes }] => {
            assert_eq!(*address, text_addr);
            assert!(bytes.len() <= (original_units + 1) * 2);
            assert_eq!(&bytes[bytes.len() - 2..], &[0, 0]);
        }
        other => panic!("unexpected ops: {other:?}"),
    }

    reset_rgss3_state();
}

#[test]
fn other_embed_callback_returns_none_when_translation_matches_source() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let text = wide_null_terminated("こんにちは");
    let text_addr = text.as_ptr() as usize;
    let mut stack = stack_with_other_args(0x0040_1234, text_addr);
    let context = context_with_stack(stack.as_mut_ptr());

    let mut translated = utf16_bytes("こんにちは");
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_other();
    assert!(rgss3_other_embed_callback(&config, &context, &translated).is_none());

    reset_rgss3_state();
}

#[test]
fn other_embed_callback_returns_none_when_retaddr_inside_choice_function() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();
    let function_address = 0x5000_1000usize;
    RGSS3_CHOICE_FUNCTION_ADDRESS.store(function_address, Ordering::Relaxed);

    let text = wide_null_terminated("こんにちは");
    let text_addr = text.as_ptr() as usize;
    let mut stack = stack_with_other_args(function_address + 0x10, text_addr);
    let context = context_with_stack(stack.as_mut_ptr());

    let translated_units: Vec<u16> = "안녕".encode_utf16().collect();
    let mut translated: Vec<u8> = translated_units
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    translated.extend_from_slice(&[0, 0]);

    let config = HookConfig::embed_rgss3_other();
    assert!(rgss3_other_embed_callback(&config, &context, &translated).is_none());

    reset_rgss3_state();
}

#[test]
fn other_embed_callback_returns_none_when_text_address_unreadable() {
    let _guard = RGSS3_STATE_TEST_LOCK.lock().unwrap();
    reset_rgss3_state();

    let mut stack = stack_with_other_args(0x0040_1234, 4);
    let context = context_with_stack(stack.as_mut_ptr());
    let config = HookConfig::embed_rgss3_other();
    assert!(rgss3_other_embed_callback(&config, &context, b"a\0").is_none());

    reset_rgss3_state();
}
