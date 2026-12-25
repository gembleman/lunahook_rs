use super::*;
use crate::engine::DetectionEvidence;
use crate::engine::test_support::{assert_wrong_arch, evidence, executable};

fn caller_range(
    base: usize,
    call_off: usize,
    slot_off: usize,
    sig_off: usize,
    boundary: usize,
    textout: usize,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;
    bytes[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    bytes[slot_off..slot_off + 4].copy_from_slice(&(textout as u32).to_le_bytes());
    bytes[sig_off..sig_off + 4].copy_from_slice(&CALLER_SIG.to_le_bytes());
    bytes[boundary - 4..boundary].copy_from_slice(&[0xcc; 4]);
    bytes
}

#[test]
fn detect_requires_data_hxp_evidence_and_gates_x64() {
    let adapter = HxpAdapter;
    let present = DetectionEvidence::new(Architecture::X86, ["DATA\\game.HXP"]);
    assert_eq!(adapter.detect(&present), DetectionResult::Match);
    let absent = DetectionEvidence::new(Architecture::X86, ["readme.txt"]);
    assert_eq!(adapter.detect(&absent), DetectionResult::NoMatch);
    let x64 = DetectionEvidence::new(Architecture::X64, ["DATA\\game.HXP"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_full_resolves_caller_to_enclosing_aligned_function() {
    let adapter = HxpAdapter;
    let base = 0x100000usize;
    let textout = 0x7ff8_abc0usize;

    let bytes = caller_range(base, 0x2000, 0x3000, 0x1f04, 0x1f00, textout);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(textout))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "HXP");
    assert_eq!(candidates[0].address, base + 0x1f00);
}
