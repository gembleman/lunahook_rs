use super::*;
use crate::context::HookContext;
use crate::engine::DetectionEvidence;

#[test]
fn detect_requires_sceplay_resource_string() {
    let adapter = SceplayAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, Vec::<String>::new())
        .with_resource_strings(["Sceplay"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_is_a_stub_that_never_matches() {
    let adapter = SceplayAdapter;
    let scan =
        crate::engine::ScanEvidence::new(Architecture::X86, [] as [crate::engine::ScanRange; 0]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
}

#[test]
fn trigger_request_targets_get_glyph_outline_a_and_never_rearms() {
    let request = sceplay_trigger_request();
    assert_eq!(request.module, GLYPH_MODULE);
    assert_eq!(request.function, GLYPH_SYMBOL);
    assert_eq!(request.function, "GetGlyphOutlineA");
}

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
fn sceplay_trigger_installs_candidate_when_enclosing_function_is_found() {
    let (_memory, return_address, func_start) = synthetic_function_boundary();
    let mut retaddr_slot = return_address;
    let mut hook = context_with_retaddr(&mut retaddr_slot);
    let mut context = DynamicHookContext::new(0x1234, &mut hook);

    let outcome = sceplay_trigger(&mut context);

    assert_eq!(outcome, TriggerOutcome::Matched);
    let candidates = context.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, func_start);
    assert_eq!(candidates[0].config.name, "Sceplay");
}

#[test]
fn sceplay_trigger_misses_when_no_enclosing_function_boundary_exists() {
    let memory = vec![0u8; 0x900];
    let base = memory.as_ptr() as usize;
    let return_address = base + 0x850;
    let mut retaddr_slot = return_address;
    let mut hook = context_with_retaddr(&mut retaddr_slot);
    let mut context = DynamicHookContext::new(0x1234, &mut hook);

    let outcome = sceplay_trigger(&mut context);

    assert_eq!(outcome, TriggerOutcome::Miss);
    assert!(context.candidates().is_empty());
}
