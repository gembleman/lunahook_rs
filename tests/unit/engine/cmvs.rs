use super::*;
use crate::engine::test_support::{assert_wrong_arch, executable};
use crate::engine::{DetectionEvidence, ScanEvidence};

fn evidence(ranges: Vec<ScanRange>) -> ScanEvidence {
    ScanEvidence::new(Architecture::X64, ranges)
}

fn glyph_caller_range(
    _base: usize,
    call_off: usize,
    slot_off: usize,
    align_off: usize,
    glyph: usize,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;
    let disp = (slot_off as isize - call_off as isize - 6) as u32;
    bytes[call_off + 2..call_off + 6].copy_from_slice(&disp.to_le_bytes());

    bytes[slot_off..slot_off + 8].copy_from_slice(&(glyph as u64).to_le_bytes());
    bytes[align_off..align_off + 4].copy_from_slice(&[0xcc; 4]);
    bytes
}

#[test]
fn detect_requires_cpz_evidence_and_gates_x64() {
    let adapter = CmvsAdapter::new();
    let present = DetectionEvidence::new(
        Architecture::X64,
        ["data\\pack\\Arc_cc.cpz", "data\\pack\\bg.cpz"],
    );
    assert_eq!(adapter.detect(&present), DetectionResult::Match);

    let other = DetectionEvidence::new(Architecture::X64, ["data\\pack\\voice.cpz"]);
    assert_eq!(adapter.detect(&other), DetectionResult::Match);

    let absent = DetectionEvidence::new(Architecture::X64, ["readme.txt"]);
    assert_eq!(adapter.detect(&absent), DetectionResult::NoMatch);

    let x86 = DetectionEvidence::new(Architecture::X86, ["data\\pack\\x.cpz"]);
    assert_wrong_arch(adapter.detect(&x86), Architecture::X64, Architecture::X86);
}

#[test]
fn discover_char_finds_the_glyph_caller_after_its_align_padding() {
    let adapter = CmvsAdapter::new();
    let base = 0x100000usize;
    let glyph = 0x7ff8_abc0usize;
    let bytes = glyph_caller_range(base, 0x2000, 0x3000, 0x1f00, glyph);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter.discover_char(&input, glyph).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1f00 + 4);
    assert_eq!(candidates[0].config.name, "CMVS");
}

#[test]
fn discover_char_returns_none_for_foreign_glyph_or_no_caller() {
    let adapter = CmvsAdapter::new();
    let base = 0x100000usize;
    let glyph = 0x7ff8_abc0usize;

    let foreign = glyph_caller_range(base, 0x2000, 0x3000, 0x1f00, 0x1111_2222);
    let input = evidence(vec![executable(base, foreign)]);
    assert_eq!(
        adapter.discover_char(&input, glyph),
        DiscoveryResult::NoMatch
    );

    let none = evidence(vec![executable(base, vec![0x41; 0x4000])]);
    assert_eq!(
        adapter.discover_char(&none, glyph),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_embed_getptr_hooks_the_last_distinct_function() {
    let adapter = CmvsAdapter::new();
    let base = 0x100000usize;

    let mut bytes = vec![0x41; 0x4000];
    bytes[..0x10].fill(0xcc);
    let sig: &[u8] = GETPTR_SIGNATURE;
    bytes[0x30..0x30 + sig.len()].copy_from_slice(sig);
    bytes[(0x100 - 0x10)..0x100].fill(0xcc);
    bytes[0x150..0x150 + sig.len()].copy_from_slice(sig);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter.discover_embed(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100, "getptr keeps the last");
    assert_eq!(candidates[0].config.name, "EmbedCMVS");
}

#[test]
fn find_aligned_for_getptr_matches_the_boundary() {
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];
    bytes[(0x100 - 0x10)..0x100].fill(0xcc);
    let range = executable(base, bytes);
    assert_eq!(
        find_enclosing_aligned_function(&range, base + 0x150, MAX_FUNCTION_SIZE),
        Some(base + 0x100)
    );
}

#[test]
fn discover_embed_getptr2_requires_exactly_two_counts() {
    let adapter = CmvsAdapter::new();
    let base = 0x100000usize;

    let mut bytes = vec![0x41; 0x4000];
    bytes[(0x800 - 0x10)..0x800].fill(0xcc);
    bytes[0x900..0x905].copy_from_slice(&[0xB8, 0x4a, 0x81, 0x00, 0x00]);
    bytes[0xa00..0xa05].copy_from_slice(&[0xB8, 0x45, 0x81, 0x00, 0x00]);
    bytes[0xb00..0xb05].copy_from_slice(&[0xB8, 0x4c, 0x81, 0x00, 0x00]);
    bytes[0xc00..0xc05].copy_from_slice(&[0xB8, 0x4c, 0x81, 0x00, 0x00]);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter.discover_embed(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x800);
    assert_eq!(candidates[0].config.name, "EmbedCMVS");
}

#[test]
fn discover_embed_getptr2_none_when_no_function_has_exactly_two() {
    let adapter = CmvsAdapter::new();
    let base = 0x100000usize;

    let mut bytes = vec![0x41; 0x4000];
    bytes[(0x800 - 0x10)..0x800].fill(0xcc);
    bytes[0x900..0x905].copy_from_slice(&[0xB8, 0x4a, 0x81, 0x00, 0x00]);
    let input = evidence(vec![executable(base, bytes)]);
    assert_eq!(adapter.discover_embed(&input), DiscoveryResult::NoMatch);

    let mut bytes = vec![0x41; 0x4000];
    bytes[(0x800 - 0x10)..0x800].fill(0xcc);
    bytes[0x900..0x905].copy_from_slice(&[0xB8, 0x4a, 0x81, 0x00, 0x00]);
    bytes[0xa00..0xa05].copy_from_slice(&[0xB8, 0x4a, 0x81, 0x00, 0x00]);
    bytes[0xb00..0xb05].copy_from_slice(&[0xB8, 0x4a, 0x81, 0x00, 0x00]);
    let input = evidence(vec![executable(base, bytes)]);
    assert_eq!(adapter.discover_embed(&input), DiscoveryResult::NoMatch);
}

#[test]
fn discover_full_runs_both_halves_and_keeps_every_candidate() {
    let adapter = CmvsAdapter::new();
    let base = 0x100000usize;
    let glyph = 0x7ff8_abc0usize;

    let mut bytes = glyph_caller_range(base, 0x2000, 0x3000, 0x1f00, glyph);

    bytes[(0x800 - 0x10)..0x800].fill(0xcc);
    bytes[0x900..0x905].copy_from_slice(&[0xB8, 0x4a, 0x81, 0x00, 0x00]);
    bytes[0xa00..0xa05].copy_from_slice(&[0xB8, 0x4a, 0x81, 0x00, 0x00]);
    let both = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&both, Some(glyph))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].config.name, "CMVS");
    assert_eq!(candidates[1].config.name, "EmbedCMVS");
    assert_eq!(candidates[0].address, base + 0x1f00 + 4);
    assert_eq!(candidates[1].address, base + 0x800);

    let mut embed_only_bytes = vec![0x41; 0x4000];
    embed_only_bytes[(0x800 - 0x10)..0x800].fill(0xcc);
    embed_only_bytes[0x900..0x905].copy_from_slice(&[0xB8, 0x4a, 0x81, 0x00, 0x00]);
    embed_only_bytes[0xa00..0xa05].copy_from_slice(&[0xB8, 0x4a, 0x81, 0x00, 0x00]);
    let embed_ev = evidence(vec![executable(base, embed_only_bytes)]);
    let candidates = adapter
        .discover_full(&embed_ev, Some(glyph))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "EmbedCMVS");

    let candidates = adapter.discover_full(&embed_ev, None).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "EmbedCMVS");

    let empty = evidence(vec![executable(base, vec![0x41; 0x4000])]);
    assert_eq!(
        adapter.discover_full(&empty, Some(glyph)),
        DiscoveryResult::NoMatch
    );

    let x86 = ScanEvidence::new(Architecture::X86, []);
    assert!(matches!(
        adapter.discover_full(&x86, None),
        DiscoveryResult::Unsupported { .. }
    ));
}
