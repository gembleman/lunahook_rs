use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_triangle_requires_execle_exe() {
    let adapter = TriangleAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Execle.exe"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn detect_triangle2_requires_both_pix_files() {
    let adapter = Triangle2Adapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["pix.bin", "pix.xml"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["pix.bin"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn triangle_short_jz_follows_e8_target() {
    let adapter = TriangleAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x100] = 0x3c;
    bytes[0x101] = 0x40;
    bytes[0x102] = 0x75;
    bytes[0x103] = 0x10;

    bytes[0x114] = 0xe8;
    bytes[0x115..0x119].copy_from_slice(&0x1c_i32.to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x135);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert_eq!(candidates[0].config.name, "Triangle");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn triangle_near_jnz_path_follows_e8_target() {
    let adapter = TriangleAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x80] = 0x3c;
    bytes[0x81] = 0x40;
    bytes[0x82] = 0x0f;
    bytes[0x83] = 0x85;
    bytes[0x84..0x88].copy_from_slice(&0x40_i32.to_le_bytes());

    bytes[0xc8] = 0xe8;
    bytes[0xc9..0xcd].copy_from_slice(&(-8_i32).to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0xc5);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn triangle2_short_circuits_to_triangle2_strategy() {
    let adapter = Triangle2Adapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(TRI2_SIG)
        .bytes()
        .to_vec();
    bytes[0x120..0x120 + sig.len()].copy_from_slice(&sig);

    bytes[0x10c..0x110].fill(0xcc);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x110);
            assert_eq!(candidates[0].config.name, "triangle");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 20);
            assert!(param.flags.contains(HookType::CODEC_UTF8));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn triangle_pix_falls_through_when_triangle2_absent() {
    let adapter = Triangle2Adapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(PIX_SIG)
        .bytes()
        .to_vec();
    bytes[0x80..0x80 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x80);
            assert_eq!(candidates[0].config.name, "TrianglePix");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -8);
            assert!(param.flags.contains(HookType::CODEC_UTF8));
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(!param.flags.contains(HookType::DATA_INDIRECT));
            assert!(param.filter_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn triangle_trigger_request_targets_text_out_a() {
    let request = triangle_trigger_request();
    assert_eq!(request.module, TEXT_OUT_A_MODULE);
    assert_eq!(request.function, TEXT_OUT_A_SYMBOL);
    assert_eq!(request.function, "TextOutA");
}

#[test]
fn triangle2_text_out_a_filter_clears_black_triangle_marker() {
    let hp = HookParam::default();
    let mut hit = FilterBuffer::from_bytes(b"na\x81\xa5no");
    triangle2_text_out_a_filter(&mut hit, &hp);
    assert!(hit.is_empty());

    let mut clean = FilterBuffer::from_bytes(b"plain text");
    triangle2_text_out_a_filter(&mut clean, &hp);
    assert!(!clean.is_empty());
}

mod triangle_trigger_chain {
    use super::*;
    use crate::context::HookContext;

    fn align_up(value: usize, align: usize) -> usize {
        (value + align - 1) & !(align - 1)
    }

    fn context_with_retaddr(retaddr_slot: &mut usize) -> HookContext {
        let mut hook: HookContext = unsafe { std::mem::zeroed() };
        hook.stack = retaddr_slot as *mut usize;
        hook
    }

    #[test]
    fn installs_candidate_when_enclosing_function_is_found_without_jmp_byte() {
        let mut memory = vec![0u8; 0x900];
        let base = memory.as_ptr() as usize;
        let func_start = align_up(base + 0x810, 16);
        let marker = func_start - 4 - base;
        memory[marker..marker + 4].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
        let return_address = func_start + 8;

        let mut retaddr_slot = return_address;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = triangle_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Matched);
        let candidates = context.candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address, func_start);
        assert_eq!(candidates[0].config.name, "Triangle2_TextOutA");
    }

    #[test]
    fn falls_back_to_strict_search_when_preceding_byte_is_a_short_jmp() {
        let mut memory = vec![0u8; 0x900];
        let base = memory.as_ptr() as usize;

        let loose_addr = align_up(base + 0x810, 16);
        let loose_marker = loose_addr - 4 - base;
        memory[loose_marker..loose_marker + 4].copy_from_slice(&[0x00, 0x00, 0xeb, 0xc3]);

        let strict_addr = loose_addr - 0x20;
        let strict_marker = strict_addr - 4 - base;
        memory[strict_marker..strict_marker + 4].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);

        let return_address = loose_addr + 8;
        let mut retaddr_slot = return_address;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = triangle_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Matched);
        let candidates = context.candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address, strict_addr);
        assert_eq!(candidates[0].config.name, "Triangle2_TextOutA");
    }

    #[test]
    fn misses_when_no_enclosing_function_for_retaddr() {
        let memory = vec![0u8; 0x900];
        let base = memory.as_ptr() as usize;
        let return_address = base + 0x850;

        let mut retaddr_slot = return_address;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = triangle_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }
}
