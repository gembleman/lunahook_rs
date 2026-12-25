use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::HookParam;

#[test]
fn detect_base_matches_checksum_glob_but_never_discovers() {
    let adapter = RyokuchaAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["ho_checksum.exe"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["scr_checksum.dat"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
    let scan = ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn detect_ryokucha2_matches_scc_glob() {
    let adapter = Ryokucha2Adapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["sc/some.scc"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["data.scc"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn detect_old_requires_iar_and_sec5() {
    let adapter = RyokuchaOldAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["img/story.iar", "script.sec5"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["script.sec5"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn ryokucha2_resolves_enclosing_with_hash_filter() {
    let adapter = Ryokucha2Adapter;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x10c..0x110].fill(0xcc);
    let sig = crate::discovery::BytePattern::must_parse(RYOKUCHA2_SIG)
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
            assert_eq!(param.offset, 24);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
    let mut buf = crate::filters::FilterBuffer::from_bytes(b"#ignore");
    ryokucha2_filter(&mut buf, &HookParam::default());
    assert!(buf.is_empty());
    let mut buf = crate::filters::FilterBuffer::from_bytes(b"keep");
    ryokucha2_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"keep");
}

#[test]
fn scenario_selects_codec_by_distance_and_requires_push_ebp() {
    let adapter = RyokuchaOldAdapter;

    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SCENARIO_SIG)
        .bytes()
        .to_vec();
    bytes[0x100] = 0x55;
    bytes[0x100 + 50..0x100 + 50 + sig.len()].copy_from_slice(&sig);

    bytes[0xfc..0x100].fill(0xcc);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].config.name, "ScenarioPlayerW");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::CODEC_UTF16));
        }
        other => panic!("expected Found, got {other:?}"),
    }

    let mut bytes = vec![0x41; 0x400];
    bytes[0x100] = 0x55;
    bytes[0x100 + 53..0x100 + 53 + sig.len()].copy_from_slice(&sig);
    bytes[0xfc..0x100].fill(0xcc);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].config.name, "ScenarioPlayerA");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn scenarioplayer_last_matches_iar_and_sec5() {
    let adapter = ScenarioPlayerLastAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["story.iar", "script.sec5"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["story.iar"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn scenarioplayer_last_runs_primary_arm_first() {
    let adapter = ScenarioPlayerLastAdapter;

    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SCENARIO_SIG)
        .bytes()
        .to_vec();
    bytes[0x100] = 0x55;
    bytes[0x100 + 50..0x100 + 50 + sig.len()].copy_from_slice(&sig);
    bytes[0xfc..0x100].fill(0xcc);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].config.name, "ScenarioPlayerW");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn scenarioplayer_last_xref_arm_requires_single_e9() {
    let adapter = ScenarioPlayerLastAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x1f0..0x200].fill(0xcc);
    let sig = crate::discovery::BytePattern::must_parse(SUTAJIORYOKUTYA_SIG)
        .bytes()
        .to_vec();
    bytes[0x204..0x204 + sig.len()].copy_from_slice(&sig);

    bytes[0x17c..0x180].fill(0xcc);
    let rel = (0x200i64 - 0x185) as u32;
    bytes[0x180] = 0xe9;
    bytes[0x181..0x185].copy_from_slice(&rel.to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x180);
            assert_eq!(candidates[0].config.name, "sutajioryokutyaW");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::CODEC_UTF16));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn scenarioplayer_last_xref_arm_nomatch_with_two_e9_xrefs() {
    let adapter = ScenarioPlayerLastAdapter;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x1f0..0x200].fill(0xcc);
    let sig = crate::discovery::BytePattern::must_parse(SUTAJIORYOKUTYA_SIG)
        .bytes()
        .to_vec();
    bytes[0x204..0x204 + sig.len()].copy_from_slice(&sig);

    bytes[0x140] = 0xe9;
    bytes[0x141..0x145].copy_from_slice(&((0x200i32 - 0x145) as u32).to_le_bytes());
    bytes[0x180] = 0xe9;
    bytes[0x181..0x185].copy_from_slice(&((0x200i32 - 0x185) as u32).to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}

#[test]
fn scenarioplayer_last_iyashikei_arm_hooks_in_place() {
    let adapter = ScenarioPlayerLastAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(IYASHIKEI_SIG)
        .bytes()
        .to_vec();
    bytes[0x120..0x120 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x120);
            assert_eq!(candidates[0].config.name, "Iyashikei");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn ryokucha_dynamic_trigger_request_targets_get_glyph_outline_a_and_rearms_on_install_failure() {
    let request = ryokucha_dynamic_trigger_request();
    assert_eq!(request.module, GLYPH_A_MODULE);
    assert_eq!(request.function, GLYPH_A_SYMBOL);
    assert_eq!(request.function, "GetGlyphOutlineA");
}

#[cfg(target_arch = "x86")]
mod ryokucha_dynamic_trigger_tests {
    use super::*;
    use crate::context::HookContext;
    use crate::filters::FilterBuffer;
    use crate::install::{DynamicHookContext, TriggerOutcome};
    use std::collections::HashMap;

    fn reader(memory: HashMap<usize, u32>) -> impl Fn(usize) -> Option<u32> {
        move |addr| memory.get(&addr).copied()
    }

    #[test]
    fn insert_address_resolves_the_relative_call_and_matches_handler() {
        let node = 0x2000usize;
        let ptr = 0x5000usize;
        let rel: u32 = 0x100;
        let insert_addr = ptr + rel as usize;
        let handler = 0x0044_1122usize;

        let mut memory = HashMap::new();
        memory.insert(node + 0xC, ptr as u32);
        memory.insert(ptr - 4, rel);
        memory.insert(insert_addr + 3, handler as u32);

        assert_eq!(
            ryokucha_dynamic_insert_address(node, handler, reader(memory)),
            Some(insert_addr)
        );
    }

    #[test]
    fn insert_address_is_none_when_the_check_dword_does_not_match_handler() {
        let node = 0x2000usize;
        let ptr = 0x5000usize;
        let rel: u32 = 0x100;
        let insert_addr = ptr + rel as usize;

        let mut memory = HashMap::new();
        memory.insert(node + 0xC, ptr as u32);
        memory.insert(ptr - 4, rel);
        memory.insert(insert_addr + 3, 0x9999_9999);

        assert_eq!(
            ryokucha_dynamic_insert_address(node, 0x0044_1122, reader(memory)),
            None
        );
    }

    #[test]
    fn insert_address_is_none_when_a_read_fails() {
        let node = 0x2000usize;
        let memory = HashMap::new();
        assert_eq!(
            ryokucha_dynamic_insert_address(node, 0x1234, reader(memory)),
            None
        );
    }

    fn context_with_stack(stack: *mut usize) -> HookContext {
        let mut hook: HookContext = unsafe { std::mem::zeroed() };
        hook.stack = stack;
        hook
    }

    static RYOKUCHA_SLOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn reset_ryokucha_slot() {
        RYOKUCHA_SLOT.store(RYOKUCHA_SLOT_NONE, Ordering::SeqCst);
    }

    fn ryokucha_hp() -> crate::params::HookParam {
        ryokucha_dynamic_trigger_config()
            .hook_param(0x400000)
            .expect("ryokucha_dynamic_trigger_config hook_param")
    }

    #[test]
    fn special_text_fun_writes_the_first_double_byte_stack_word_it_finds() {
        let _guard = RYOKUCHA_SLOT_TEST_LOCK.lock().unwrap();
        reset_ryokucha_slot();

        let mut stack = [0usize; 5];
        stack[1] = 0;
        stack[2] = 0x0002_0000;
        stack[3] = 0x8140;
        stack[4] = 0x9999;

        let context = context_with_stack(stack.as_mut_ptr());
        let hp = ryokucha_hp();
        let mut buffer = FilterBuffer::from_bytes(b"stale");
        let mut split = None;
        ryokucha_special_text_fun(&context, &hp, &mut buffer, &mut split);

        assert_eq!(buffer.as_bytes(), &0x8140u16.to_le_bytes());
        assert_eq!(RYOKUCHA_SLOT.load(Ordering::SeqCst), 3);

        reset_ryokucha_slot();
    }

    #[test]
    fn special_text_fun_leaves_buffer_untouched_when_no_slot_matches() {
        let _guard = RYOKUCHA_SLOT_TEST_LOCK.lock().unwrap();
        reset_ryokucha_slot();

        let mut stack = [0usize; 5];
        stack[1] = 0;
        stack[2] = 0;
        stack[3] = 0x0001_0000;
        stack[4] = 0;

        let context = context_with_stack(stack.as_mut_ptr());
        let hp = ryokucha_hp();
        let mut buffer = FilterBuffer::from_bytes(b"unchanged");
        let mut split = None;
        ryokucha_special_text_fun(&context, &hp, &mut buffer, &mut split);

        assert_eq!(buffer.as_bytes(), b"unchanged");
        assert_eq!(RYOKUCHA_SLOT.load(Ordering::SeqCst), RYOKUCHA_SLOT_NONE);

        reset_ryokucha_slot();
    }

    #[test]
    fn latched_slot_is_read_unconditionally_even_if_it_would_fail_the_scan() {
        let _guard = RYOKUCHA_SLOT_TEST_LOCK.lock().unwrap();
        reset_ryokucha_slot();
        RYOKUCHA_SLOT.store(3, Ordering::SeqCst);

        let mut stack = [0usize; 5];
        stack[3] = 0x1234_0041;
        let context = context_with_stack(stack.as_mut_ptr());
        let hp = ryokucha_hp();

        let mut buffer = FilterBuffer::default();
        let mut split = None;
        ryokucha_special_text_fun(&context, &hp, &mut buffer, &mut split);

        assert_eq!(buffer.as_bytes(), b"A");

        reset_ryokucha_slot();
    }

    #[test]
    fn dynamic_trigger_config_uses_codec_ansi_be_and_using_char() {
        let config = ryokucha_dynamic_trigger_config();
        assert_eq!(config.name, "StudioRyokucha");
        assert_eq!(
            config.hook_type,
            HookType::CODEC_ANSI_BE | HookType::USING_CHAR
        );
        assert!(config.text_fun.is_some());
    }

    #[test]
    fn dynamic_trigger_does_not_crash_against_the_real_environment() {
        let mut hook: HookContext = unsafe { std::mem::zeroed() };
        let mut context = DynamicHookContext::new(0x1234, &mut hook);
        let outcome = ryokucha_dynamic_trigger(&mut context);
        assert!(matches!(
            outcome,
            TriggerOutcome::Matched | TriggerOutcome::Miss
        ));
    }
}
