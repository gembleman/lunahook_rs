use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_is_documented_no_match() {
    let adapter = CaramelBox2Adapter;

    let input = DetectionEvidence::new(Architecture::X86, vec!["movie.mpg"]);
    assert_eq!(adapter.detect(&input), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_never_attaches() {
    let adapter = CaramelBox2Adapter;
    let scan = ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
}

#[test]
fn trigger_requests_target_text_out_a_and_get_text_extent_point32_a() {
    let requests = caramel_box2_trigger_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].module, TEXT_OUT_A_MODULE);
    assert_eq!(requests[0].function, "TextOutA");
    assert_eq!(requests[1].module, GET_TEXT_EXTENT_POINT32_A_MODULE);
    assert_eq!(requests[1].function, "GetTextExtentPoint32A");
}

mod caramel_box2_trigger_chain {
    use super::*;
    use crate::context::HookContext;
    use crate::install::{arm_trigger, disarm_trigger, run_serial};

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
    fn scan_installs_candidate_when_enclosing_function_is_found() {
        let (_memory, return_address, func_start) = synthetic_function_boundary();
        let mut retaddr_slot = return_address;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = caramel_box2_scan(&mut context);

        assert_eq!(outcome, TriggerOutcome::Matched);
        let candidates = context.candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address, func_start);
        assert_eq!(candidates[0].config.name, "CaramelBox");
    }

    #[test]
    fn scan_misses_when_no_enclosing_function_boundary_exists() {
        let memory = vec![0u8; 0x900];
        let base = memory.as_ptr() as usize;
        let return_address = base + 0x850;
        let mut retaddr_slot = return_address;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = caramel_box2_scan(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }

    #[test]
    fn a_successful_match_disarms_the_sibling_address() {
        let _serial = run_serial();
        const TEXT_OUT_A: usize = 0x7fff_c001;
        const GET_TEXT_EXTENT: usize = 0x7fff_c002;
        arm_trigger(GET_TEXT_EXTENT, TriggerRearmPolicy::OnMiss, |_| {
            TriggerOutcome::Miss
        });

        let state = CaramelBox2TriggerState::new();

        let mut sibling_hook: HookContext = unsafe { std::mem::zeroed() };
        let mut sibling_context = DynamicHookContext::new(GET_TEXT_EXTENT, &mut sibling_hook);
        let sibling_outcome = caramel_box2_trigger(&mut sibling_context, &state);
        assert_eq!(sibling_outcome, TriggerOutcome::Miss);

        let (_memory, return_address, func_start) = synthetic_function_boundary();
        let mut retaddr_slot = return_address;
        let mut winner_hook = context_with_retaddr(&mut retaddr_slot);
        let mut winner_context = DynamicHookContext::new(TEXT_OUT_A, &mut winner_hook);
        let winner_outcome = caramel_box2_trigger(&mut winner_context, &state);

        assert_eq!(winner_outcome, TriggerOutcome::Matched);
        assert_eq!(winner_context.candidates()[0].address, func_start);
        assert!(!disarm_trigger(GET_TEXT_EXTENT));

        let mut late_hook: HookContext = unsafe { std::mem::zeroed() };
        let mut late_context = DynamicHookContext::new(GET_TEXT_EXTENT, &mut late_hook);
        let late_outcome = caramel_box2_trigger(&mut late_context, &state);
        assert_eq!(late_outcome, TriggerOutcome::Miss);
        assert!(late_context.candidates().is_empty());

        let _ = disarm_trigger(TEXT_OUT_A);
        let _ = disarm_trigger(GET_TEXT_EXTENT);
    }
}
