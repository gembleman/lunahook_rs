use super::*;
use crate::engine::test_support::{assert_discover_wrong_arch, assert_wrong_arch};
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::HookParam;

#[test]
fn detect_matches_when_all_archives_present_on_x86() {
    let input = DetectionEvidence::new(Architecture::X86, ARCHIVE_FILES.iter().copied());
    assert_eq!(AzSystemAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_rejects_missing_archive_or_x64() {
    let partial = DetectionEvidence::new(Architecture::X86, ["voice.arc", "music.arc"]);
    assert_eq!(AzSystemAdapter.detect(&partial), DetectionResult::NoMatch);

    let x64 = DetectionEvidence::new(Architecture::X64, ARCHIVE_FILES.iter().copied());
    assert_wrong_arch(
        AzSystemAdapter.detect(&x64),
        Architecture::X86,
        Architecture::X64,
    );
}

#[test]
fn discover_locates_signature_and_builds_hook_param() {
    let base = 0x00400000;
    let mut bytes = vec![0x90; 0x1000];
    let sig_bytes = [
        0x8a, 0x1f, 0x8a, 0xc3, 0x34, 0x20, 0x04, 0x5f, 0x3c, 0x3b, 0x77, 0x15, 0x66, 0x8b, 0x17,
        0x8b, 0x44, 0x24, 0x10, 0xb9, 0x02, 0x00, 0x00, 0x00, 0x66, 0x89, 0x54, 0x24, 0x10, 0x03,
        0xf9,
    ];
    bytes[0x200..0x200 + sig_bytes.len()].copy_from_slice(&sig_bytes);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = AzSystemAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200);

    let hp: HookParam = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.address, base + 0x200);
    assert_eq!(hp.offset, Register::Edi.reg_offset());
    assert_eq!(hp.flags, HookType::USING_STRING);

    let empty_range = ScanRange::new(base, vec![0x90; 0x1000], true).unwrap();
    let empty_input = ScanEvidence::new(Architecture::X86, vec![empty_range]);
    assert_eq!(
        AzSystemAdapter.discover(&empty_input),
        DiscoveryResult::NoMatch
    );

    let x64_range = ScanRange::new(base, vec![0x90; 0x1000], true).unwrap();
    let x64_input = ScanEvidence::new(Architecture::X64, vec![x64_range]);
    assert_discover_wrong_arch(
        AzSystemAdapter.discover(&x64_input),
        Architecture::X86,
        Architecture::X64,
    );
}
