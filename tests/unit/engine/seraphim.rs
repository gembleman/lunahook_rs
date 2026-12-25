use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_all_three_dat_files() {
    let adapter = SeraphimAdapter;
    let ok = DetectionEvidence::new(
        Architecture::X86,
        ["ArchPac.Dat", "ScnPac.Dat", "Voice0.dat"],
    );
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, ["ArchPac.Dat"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn glyph_dispatch_resolves_backward_prologue() {
    let base = 0x0040_0000usize;
    let glyph = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let mut bytes = vec![0x90u8; 0x2000];

    let prologue = crate::discovery::BytePattern::must_parse(PROLOGUE_SIG);
    for (i, b) in prologue.bytes().iter().enumerate() {
        bytes[0x300 + i] = *b;
    }

    let slot_le = (slot as u32).to_le_bytes();
    bytes[0x500..0x506]
        .copy_from_slice(&[0xff, 0x15, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);
    let range = executable(bytes, base);
    let out = SeraphimAdapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(glyph),
    );
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x300);
    assert_eq!(candidates[0].config.name, "Seraphim2");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 28);
    assert!(hp.flags.contains(HookType::USING_STRING));
}

#[test]
fn missing_export_or_prologue_is_no_match() {
    let base = 0x0040_0000usize;
    let bytes = vec![0x90u8; 0x1000];
    let range = executable(bytes, base);
    let scan = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        SeraphimAdapter.discover_with_export(&scan, None),
        DiscoveryResult::NoMatch
    );
    assert_eq!(
        SeraphimAdapter.discover_with_export(&scan, Some(0x7000_0000)),
        DiscoveryResult::NoMatch
    );
}

fn fixture(with_ggow: bool) -> (usize, usize, usize, ScanRange, ScanRange) {
    let base = 0x0040_0000usize;
    let ggoa = 0x7000_0000usize;
    let ggow = 0x7001_0000usize;
    let (header_range, slots) =
        crate::engine::test_support::synthetic_iat_header_multi(base - 0x1000, &[ggoa, ggow]);
    let mut bytes = vec![0x90u8; 0x2000];
    let prologue = crate::discovery::BytePattern::must_parse(PROLOGUE_SIG);
    bytes[0x300..0x300 + prologue.bytes().len()].copy_from_slice(prologue.bytes());
    for (at, slot) in [(0x500usize, slots[0]), (0x900usize, slots[1])] {
        if at == 0x900 && !with_ggow {
            continue;
        }
        let slot_le = (slot as u32).to_le_bytes();
        bytes[at..at + 6]
            .copy_from_slice(&[0xff, 0x15, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);
    }
    (base, ggoa, ggow, header_range, executable(bytes, base))
}

#[test]
fn ggow_reference_short_circuits_the_static_seraphim2_half() {
    let (_base, ggoa, ggow, header_range, range) = fixture(true);
    let scan = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    assert_eq!(
        SeraphimAdapter.discover_with_exports(&scan, Some(ggoa), Some(ggow)),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn ggow_without_a_reference_falls_through_to_the_static_half() {
    let (base, ggoa, ggow, header_range, range) = fixture(false);
    let scan = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let out = SeraphimAdapter.discover_with_exports(&scan, Some(ggoa), Some(ggow));
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x300);
    assert_eq!(candidates[0].config.name, "Seraphim2");
}

#[test]
fn trigger_request_targets_get_glyph_outline_w_and_rearms_on_miss() {
    let request = seraphim_trigger_request();
    assert_eq!(request.module, GLYPH_W_MODULE);
    assert_eq!(request.function, GLYPH_W_SYMBOL);
    assert_eq!(request.function, "GetGlyphOutlineW");
}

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
fn seraphim_trigger_installs_candidate_when_enclosing_function_is_found() {
    let (_memory, return_address, func_start) = synthetic_function_boundary();
    let mut retaddr_slot = return_address;
    let mut hook = context_with_retaddr(&mut retaddr_slot);
    let mut context = DynamicHookContext::new(0x1234, &mut hook);

    let outcome = seraphim_trigger(&mut context);

    assert_eq!(outcome, TriggerOutcome::Matched);
    let candidates = context.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, func_start);
    assert_eq!(candidates[0].config.name, "Seraphim");
}

#[test]
fn seraphim_trigger_misses_when_no_enclosing_function_boundary_exists() {
    let memory = vec![0u8; 0x900];
    let base = memory.as_ptr() as usize;
    let return_address = base + 0x850;
    let mut retaddr_slot = return_address;
    let mut hook = context_with_retaddr(&mut retaddr_slot);
    let mut context = DynamicHookContext::new(0x1234, &mut hook);

    let outcome = seraphim_trigger(&mut context);

    assert_eq!(outcome, TriggerOutcome::Miss);
    assert!(context.candidates().is_empty());
}
