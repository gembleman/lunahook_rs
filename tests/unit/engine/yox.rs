use super::*;
use crate::engine::test_support::assert_discover_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn matching_bytes() -> Vec<u8> {
    vec![0x90, 0x48, 0x8b, 0x0f, 0x48, 0x8d, 0x54, 0x24, 0x50, 0x90]
}

#[test]
fn signature_is_exact_and_near_miss_is_rejected() {
    let adapter = YoxAdapter::new();
    let pattern = adapter.signature();
    assert_eq!(pattern.scan(&matching_bytes()), vec![1]);
    let mut near_miss = matching_bytes();
    near_miss[8] = 0x51;
    assert!(pattern.scan(&near_miss).is_empty());
}

#[test]
fn discovery_emits_only_the_first_executable_match() {
    let adapter = YoxAdapter::new();
    let first = ScanRange::new(0x1000, matching_bytes(), true).unwrap();
    let second = ScanRange::new(0x2000, matching_bytes(), true).unwrap();
    let data = ScanEvidence::new(Architecture::X64, [first, second]);
    let result = adapter.discover(&data);
    let candidates = result.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1001);

    let non_executable = ScanEvidence::new(
        Architecture::X64,
        [ScanRange::new(0x3000, matching_bytes(), false).unwrap()],
    );
    assert_eq!(adapter.discover(&non_executable), DiscoveryResult::NoMatch);
}

#[test]
fn x86_is_explicitly_unsupported_and_file_evidence_is_pure() {
    let adapter = YoxAdapter::new();
    let evidence = DetectionEvidence::new(Architecture::X64, ["base/game.DAT", "other/x.dat"]);
    assert!(adapter.detected(&evidence));
    let wrong = DetectionEvidence::new(Architecture::X64, ["base/readme.txt"]);
    assert!(!adapter.detected(&wrong));
    let path_near_misses = DetectionEvidence::new(
        Architecture::X64,
        [
            "C:/game/base/game.dat",
            "base/nested/game.dat",
            "base/../game.dat",
            "other/game.dat",
            "base/game.dat.bak",
        ],
    );
    assert!(!adapter.detected(&path_near_misses));
    let x86 = ScanEvidence::new(Architecture::X86, []);
    assert_discover_wrong_arch(adapter.discover(&x86), Architecture::X64, Architecture::X86);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn extraction_copies_ansi_bytes_without_utf8_assumption() {
    let source: [u8; 3] = [0x82, 0xa0, 0];
    let mut slots = [0usize; 27];
    slots[26] = source.as_ptr() as usize;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();
    let bytes =
        unsafe { YoxAdapter::new().extract_ansi_bytes(&context, TextReadOptions::default()) }
            .unwrap();
    assert_eq!(bytes, vec![0x82, 0xa0]);
}
