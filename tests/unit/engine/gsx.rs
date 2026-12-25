use super::*;
use crate::engine::test_support::{assert_wrong_arch, evidence, executable};
use crate::engine::{DetectionEvidence, ScanEvidence};

fn caller_range(
    base: usize,
    call_off: usize,
    slot_off: usize,
    sig_off: usize,
    gcharwidth: usize,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;
    bytes[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    bytes[slot_off..slot_off + 4].copy_from_slice(&(gcharwidth as u32).to_le_bytes());

    bytes[sig_off..sig_off + 4].copy_from_slice(&0x10ec_8b55u32.to_le_bytes());
    bytes
}

#[test]
fn detect_uses_the_resource_string_probe() {
    let adapter = GsxAdapter;
    let any = DetectionEvidence::new(Architecture::X86, ["game.exe"]);
    assert_eq!(adapter.detect(&any), DetectionResult::NoMatch);
    let resource =
        DetectionEvidence::new(Architecture::X86, ["game.exe"]).with_resource_strings([EVIDENCE]);
    assert_eq!(adapter.detect(&resource), DetectionResult::Match);
    let x64 = DetectionEvidence::new(Architecture::X64, ["game.exe"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_full_finds_the_gcharwidth_caller() {
    let adapter = GsxAdapter;
    let base = 0x100000usize;
    let gcharwidth = 0x7ff8_abc0usize;
    let bytes = caller_range(base, 0x2000, 0x3000, 0x1f00, gcharwidth);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(gcharwidth), None)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1f00);
    assert_eq!(candidates[0].config.name, "GSX");
}

#[test]
fn discover_full_needs_the_export_and_gates_x64() {
    let adapter = GsxAdapter;
    let base = 0x100000usize;
    let gcharwidth = 0x7ff8_abc0usize;
    let input = evidence(vec![executable(base, vec![0x41; 0x4000])]);
    assert_eq!(
        adapter.discover_full(&input, None, None),
        DiscoveryResult::NoMatch
    );
    assert_eq!(
        adapter.discover_full(&input, Some(gcharwidth), None),
        DiscoveryResult::NoMatch
    );
    let x64 = ScanEvidence::new(Architecture::X64, []);
    assert!(matches!(
        adapter.discover_full(&x64, Some(gcharwidth), None),
        DiscoveryResult::Unsupported { .. }
    ));
}

fn gsx2_fixture(
    base: usize,
    slot: usize,
    mov_off: usize,
    first_off: usize,
    xref_hi: usize,
    xref_lo: usize,
    second_off: usize,
) -> (Vec<u8>, usize) {
    let mut bytes = vec![0x41; 0x8000];

    bytes[mov_off] = 0x8b;
    bytes[mov_off + 1] = 0x86;
    bytes[mov_off + 2..mov_off + 6].copy_from_slice(&(slot as u32).to_le_bytes());

    bytes[first_off..first_off + 3].copy_from_slice(&[0x55, 0x8b, 0xec]);
    bytes[second_off..second_off + 3].copy_from_slice(&[0x55, 0x8b, 0xec]);

    for site in [xref_hi, xref_lo] {
        bytes[site] = 0xe8;
        let rel = (first_off as isize - (site as isize + 5)) as i32;
        bytes[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
    }
    (bytes, base + second_off)
}

#[test]
fn gsx2_discovers_through_the_mov_slot_and_two_xrefs() {
    let adapter = GsxAdapter;
    let base = 0x100000usize;
    let glyph = 0x7ff8_3333usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);

    let (bytes, expected) = gsx2_fixture(base, slot, 0x2000, 0x1f00, 0x1900, 0x1800, 0x1700);
    let input = evidence(vec![header_range, executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, None, Some(glyph))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, expected);
    let config = candidates[0].config;
    assert_eq!(config.name, "GSX");
    assert_eq!(config.hook_type, HookType::USING_CHAR);
    assert!(config.text_fun.is_some());
}

#[test]
fn gsx2_falls_back_to_the_far_call_form_when_no_mov_dispatch_exists() {
    let adapter = GsxAdapter;
    let base = 0x100000usize;
    let glyph = 0x7ff8_3333usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let (mut bytes, expected) = gsx2_fixture(base, slot, 0x2000, 0x1f00, 0x1900, 0x1800, 0x1700);

    bytes[0x2000] = 0xff;
    bytes[0x2001] = 0x15;
    let input = evidence(vec![header_range, executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, None, Some(glyph))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, expected);
}

#[test]
fn gsx2_needs_exactly_two_xrefs_and_a_slot() {
    let adapter = GsxAdapter;
    let base = 0x100000usize;
    let glyph = 0x7ff8_3333usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);

    let (mut bytes, _) = gsx2_fixture(base, slot, 0x2000, 0x1f00, 0x1900, 0x1800, 0x1700);

    bytes[0x1801..0x1805].copy_from_slice(&0u32.to_le_bytes());
    let input = evidence(vec![header_range, executable(base, bytes)]);
    assert_eq!(
        adapter.discover_full(&input, None, Some(glyph)),
        DiscoveryResult::NoMatch
    );

    assert_eq!(
        adapter.discover_full(&input, None, None),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn gsx2_text_fun_never_panics_on_a_null_context() {
    let context = unsafe { std::mem::zeroed::<HookContext>() };
    let hp = HookParam::default();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    gsx2_text_fun(&context, &hp, &mut buffer, &mut split);

    #[cfg(target_arch = "x86")]
    assert_eq!(buffer.as_bytes(), &[0, 0]);
    #[cfg(not(target_arch = "x86"))]
    assert!(buffer.is_empty());
}
