use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_matches_aos_files() {
    let adapter = AosAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["game.aos"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn aos1_hooks_back_to_push_ecx_with_data_indirect() {
    let base = 0x00400000usize;
    let sig1 = [
        0x0f, 0xbf, 0x55, 0x1c, 0x0f, 0xbf, 0x45, 0x0a, 0x0f, 0xbf, 0x75, 0x1a, 0x03, 0xd7, 0x03,
        0xc2, 0x0f, 0xbf, 0x55, 0x08, 0x03, 0xf7, 0x03, 0xd6, 0x85, 0xc9,
    ];
    let mut bytes = vec![0x90; 0x200];
    bytes[0xb4] = 0x51;
    bytes[0x100..0x100 + sig1.len()].copy_from_slice(&sig1);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = AosAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0xb4);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
    assert_eq!(hp.index, 0);
    assert_eq!(hp.flags, HookType::DATA_INDIRECT);
    assert_eq!(candidates[0].config.name, "AOS1");
}

#[test]
fn aos1_skips_match_without_push_ecx_prologue() {
    let base = 0x00400000usize;
    let sig1 = [
        0x0f, 0xbf, 0x55, 0x1c, 0x0f, 0xbf, 0x45, 0x0a, 0x0f, 0xbf, 0x75, 0x1a, 0x03, 0xd7, 0x03,
        0xc2, 0x0f, 0xbf, 0x55, 0x08, 0x03, 0xf7, 0x03, 0xd6, 0x85, 0xc9,
    ];
    let mut bytes = vec![0x90; 0x200];
    bytes[0xb4] = 0x90;
    bytes[0x100..0x100 + sig1.len()].copy_from_slice(&sig1);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = AosAdapter.discover(&input);

    assert_eq!(res, DiscoveryResult::NoMatch);
}

#[test]
fn aos2_hooks_prologue_in_place() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90; 0x100];
    let sig2 = [0x51, 0x33, 0xc0, 0x53, 0x55, 0x8b, 0x2d];
    bytes[0x40..0x40 + sig2.len()].copy_from_slice(&sig2);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = AosAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x40);
    assert_eq!(candidates[0].config.name, "AOS2");
}

fn shared_run_fixture() -> (usize, Vec<u8>, usize) {
    let base = 0x00400000usize;
    let entry = base + 0x100;
    let mut bytes = vec![0x90; 0x300];

    let call_site = base + 0x10;
    let rel = (entry as i64 - (call_site as i64 + 5)) as i32;
    bytes[call_site - base] = 0xe8;
    bytes[call_site - base + 1..call_site - base + 5].copy_from_slice(&rel.to_le_bytes());
    bytes[entry - base - 1] = 0xcc;

    bytes[0x20..0x20 + 5 * 4].copy_from_slice(&[
        0x3c, 0x10, 0x74, 0x01, 0x3c, 0x20, 0x74, 0x01, 0x3c, 0x30, 0x74, 0x01, 0x3c, 0x40, 0x74,
        0x01, 0x3c, 0x50, 0x74, 0x01,
    ]);
    (base, bytes, entry)
}

#[test]
fn aos_ex_usercall_register_probe() {
    let (base, mut bytes, entry) = shared_run_fixture();

    bytes[entry - base + 5] = 0x48;
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = AosAdapter.discover_with_export(&input, None);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1, "one candidate expected");
    assert_eq!(candidates[0].address, entry);
    assert_eq!(candidates[0].config.name, "AOS_EX");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Eax.reg_offset());
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
}

#[test]
fn aos_ex_sub_esp_probe_selects_stack_one() {
    let (base, mut bytes, entry) = shared_run_fixture();

    bytes[entry - base] = 0x83;
    bytes[entry - base + 1] = 0xec;
    bytes[entry - base + 2] = 0x44;

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = AosAdapter.discover_with_export(&input, None);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
}

#[test]
fn detect_rejects_non_x86() {
    let input = DetectionEvidence::new(Architecture::X64, vec!["game.aos"]);
    assert_wrong_arch(
        AosAdapter.detect(&input),
        Architecture::X86,
        Architecture::X64,
    );
}
