use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_emecfg_ecf() {
    let adapter = EmeAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["emecfg.ecf"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn signature_strategy_verifies_import_dispatch() {
    let adapter = EmeAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x300..0x304].copy_from_slice(&(0x7c00_aa11u32).to_le_bytes());

    let off = 0x200usize - (0x100 + 7);
    bytes[0x100..0x106].copy_from_slice(&[0x8a, 0x08, 0x80, 0xf9, 0x09, 0x75]);
    bytes[0x106] = off as u8;

    bytes[0x200..0x203].copy_from_slice(&[0x51, 0xff, 0x15]);
    bytes[0x203..0x207].copy_from_slice(&(0x10300u32).to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        Some(0x7c00_aa11),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[0].config.name, "EmonEngine");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn signature_strategy_rejects_mismatched_slot_value() {
    let adapter = EmeAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x300..0x304].copy_from_slice(&(0xdeadbeefu32).to_le_bytes());
    let off = 0x200usize - (0x100 + 7);
    bytes[0x100..0x106].copy_from_slice(&[0x8a, 0x08, 0x80, 0xf9, 0x09, 0x75]);
    bytes[0x106] = off as u8;
    bytes[0x200..0x203].copy_from_slice(&[0x51, 0xff, 0x15]);
    bytes[0x203..0x207].copy_from_slice(&(0x10300u32).to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        Some(0x7c00_aa11),
    );

    assert_eq!(out, DiscoveryResult::NoMatch);
}

#[test]
fn export_without_signature_falls_back_to_dispatch_scan() {
    let adapter = EmeAdapter;
    let mut bytes = vec![0x41; 0x2000];

    bytes[0x1300..0x1302].copy_from_slice(&[0xff, 0x15]);
    bytes[0x1302..0x1306].copy_from_slice(&(0x11800u32).to_le_bytes());
    bytes[0x1800..0x1804].copy_from_slice(&(0x7c00_aa11u32).to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        Some(0x7c00_aa11),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x1300);
            assert_eq!(candidates[0].config.name, "EmonEngine");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

static EME_STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn reset_egoto_state() {
    if let Ok(mut last) = EGOTO_LAST.lock() {
        last.clear();
    }
}

fn reset_takeout_lru() {
    if let Ok(mut cache) = TAKEOUT_LRU.lock() {
        cache.clear();
    }
}

#[rustfmt::skip]
fn egoto_pattern_bytes() -> [u8; 56] {
    [
        0xa1, 0x00, 0x00, 0x00, 0x00,
        0x53,
        0x8b, 0x5c, 0x24, 0x0c,
        0x55,
        0x8b, 0xa8, 0x00, 0x00, 0x00, 0x00,
        0x8b, 0x90, 0x00, 0x00, 0x00, 0x00,
        0x56,
        0x8b, 0xb0, 0x00, 0x00, 0x00, 0x00,
        0x2b, 0xee,
        0x57,
        0x8d, 0x4c, 0x2b, 0x02,
        0x3b, 0xca,
        0x0f, 0x82, 0x00, 0x00, 0x00, 0x00,
        0x8b, 0x88, 0x00, 0x00, 0x00, 0x00,
        0x6a, 0x00,
        0x83, 0xc9, 0x08,
    ]
}

#[test]
fn egoto_discovers_every_match_in_executable_ranges() {
    let adapter = EmeAdapter;
    let mut bytes = vec![0x90u8; 0x400];
    let pattern = egoto_pattern_bytes();
    bytes[0x10..0x10 + pattern.len()].copy_from_slice(&pattern);
    bytes[0x200..0x200 + pattern.len()].copy_from_slice(&pattern);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    match adapter.egoto(&input) {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].address, 0x10000 + 0x10);
            assert_eq!(candidates[1].address, 0x10000 + 0x200);
            assert!(candidates.iter().all(|c| c.config.name == "egoto"));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn egoto_no_match_returns_no_match() {
    let adapter = EmeAdapter;
    let bytes = vec![0x90u8; 0x100];
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(adapter.egoto(&input), DiscoveryResult::NoMatch);
}

#[test]
fn egoto_present_checks_for_the_egoto_candidate_name() {
    let egoto_found = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::egoto(),
    }]);
    assert!(egoto_present(&egoto_found));

    let emeengine_found = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x2000,
        config: HookConfig::emonengine(),
    }]);
    assert!(!egoto_present(&emeengine_found));
    assert!(!egoto_present(&DiscoveryResult::NoMatch));
}

#[test]
fn egoto_filter_drops_when_last_text_ends_with_new_text() {
    let _guard = EME_STATE_TEST_LOCK.lock().unwrap();
    reset_egoto_state();
    let hp = HookParam::default();

    let mut first = FilterBuffer::from_bytes(b"hello world");
    egoto_filter(&mut first, &hp);
    assert_eq!(first.as_bytes(), b"hello world");

    let mut second = FilterBuffer::from_bytes(b"world");
    egoto_filter(&mut second, &hp);
    assert!(second.is_empty());
}

#[test]
fn egoto_filter_applies_tegoto_regex_pipeline_when_not_duplicate() {
    let _guard = EME_STATE_TEST_LOCK.lock().unwrap();
    reset_egoto_state();
    let hp = HookParam::default();

    let input: &[u8] = &[
        0x81, 0x40, b'h', b'e', b'l', b'l', b'o', b'\t', 0x81, 0x40, 0x81, 0x40, b'w', b'o', b'r',
        b'l', b'd', b'\r',
    ];
    let mut buf = FilterBuffer::from_bytes(input);
    egoto_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"helloworld");
}

#[test]
fn takeout_lru_touch_deduplicates_recent_text() {
    let _guard = EME_STATE_TEST_LOCK.lock().unwrap();
    reset_takeout_lru();
    assert!(!takeout_lru_touch(b"hello"));
    assert!(takeout_lru_touch(b"hello"));
    assert!(!takeout_lru_touch(b"world"));
}

#[test]
fn takeout_lru_touch_evicts_oldest_beyond_capacity() {
    let _guard = EME_STATE_TEST_LOCK.lock().unwrap();
    reset_takeout_lru();
    for i in 0..10u8 {
        assert!(!takeout_lru_touch(&[i]));
    }
    assert!(!takeout_lru_touch(&[10]));
    assert!(
        !takeout_lru_touch(&[0]),
        "밀려난 항목은 새 항목으로 취급한다"
    );
    assert!(
        takeout_lru_touch(&[9]),
        "아직 용량 안에 남은 항목은 중복으로 감지한다"
    );
}

#[test]
fn takeout_filter_strips_tabs_then_dedupes_via_lru() {
    let _guard = EME_STATE_TEST_LOCK.lock().unwrap();
    reset_takeout_lru();
    let hp = HookParam::default();

    let mut first = FilterBuffer::from_bytes(b"hel\tlo");
    takeout_filter(&mut first, &hp);
    assert_eq!(first.as_bytes(), b"hello");

    let mut second = FilterBuffer::from_bytes(b"hello");
    takeout_filter(&mut second, &hp);
    assert!(second.is_empty());
}

#[test]
fn takeout_trigger_request_targets_get_glyph_outline_a() {
    let request = takeout_trigger_request();
    assert_eq!(request.module, GLYPH_MODULE);
    assert_eq!(request.function, GLYPH_SYMBOL);
    assert_eq!(request.function, "GetGlyphOutlineA");
}

mod takeout_trigger_tests {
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

        let outcome = takeout_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Matched);
        let candidates = context.candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address, func_start);
        assert_eq!(candidates[0].config.name, "takeout");
    }

    #[test]
    fn misses_when_no_enclosing_function_boundary_exists() {
        let memory = vec![0u8; 0x900];
        let base = memory.as_ptr() as usize;
        let return_address = base + 0x850;
        let mut retaddr_slot = return_address;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = takeout_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }
}
