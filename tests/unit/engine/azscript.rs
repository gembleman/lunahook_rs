use super::*;
use crate::engine::test_support::{assert_discover_wrong_arch, assert_wrong_arch};
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::HookParam;

#[test]
fn detect_matches_when_all_archives_present_on_x86() {
    let input = DetectionEvidence::new(Architecture::X86, ARCHIVE_FILES.iter().copied());
    assert_eq!(AzScriptAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_rejects_missing_archive_or_x64() {
    let partial = DetectionEvidence::new(Architecture::X86, ["scenario.axr", "bgm.axr"]);
    assert_eq!(AzScriptAdapter.detect(&partial), DetectionResult::NoMatch);

    let x64 = DetectionEvidence::new(Architecture::X64, ARCHIVE_FILES.iter().copied());
    assert_wrong_arch(
        AzScriptAdapter.detect(&x64),
        Architecture::X86,
        Architecture::X64,
    );
}

#[test]
fn discover_locates_signature_and_builds_hook_param() {
    let base = 0x00400000;
    let mut bytes = vec![0x90; 0x1000];
    let sig_bytes = [
        0x8b, 0x44, 0x24, 0x10, 0x56, 0x8b, 0x74, 0x24, 0x08, 0x6a, 0x00, 0x50, 0x56, 0xe8, 0x11,
        0x22, 0x33, 0x44, 0x83, 0xc4, 0x0c, 0x85, 0xc0, 0x7c, 0x05, 0x8b, 0x4e, 0x04, 0x8d, 0x54,
        0x24, 0x1c, 0x51, 0x52, 0xe8, 0x55, 0x66, 0x77, 0x88, 0x85, 0xc0, 0x74, 0x02,
    ];
    bytes[0x180..0x180 + sig_bytes.len()].copy_from_slice(&sig_bytes);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = AzScriptAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x180);

    let hp: HookParam = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.address, base + 0x180);
    assert_eq!(hp.offset, 24);
    assert_eq!(hp.flags, HookType::USING_STRING);

    let empty_range = ScanRange::new(base, vec![0x90; 0x1000], true).unwrap();
    let empty_input = ScanEvidence::new(Architecture::X86, vec![empty_range]);
    assert_eq!(
        AzScriptAdapter.discover(&empty_input),
        DiscoveryResult::NoMatch
    );

    let x64_range = ScanRange::new(base, vec![0x90; 0x1000], true).unwrap();
    let x64_input = ScanEvidence::new(Architecture::X64, vec![x64_range]);
    assert_discover_wrong_arch(
        AzScriptAdapter.discover(&x64_input),
        Architecture::X86,
        Architecture::X64,
    );
}
