use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::{HookParam, HookType};

#[test]
fn detect_matches_on_script_caf() {
    let input = DetectionEvidence::new(Architecture::X86, [ARCHIVE_FILE]);
    assert_eq!(TarteAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_rejects_missing_file_or_x64() {
    let empty = DetectionEvidence::new(Architecture::X86, ["other.dat"]);
    assert_eq!(TarteAdapter.detect(&empty), DetectionResult::NoMatch);

    let x64 = DetectionEvidence::new(Architecture::X64, [ARCHIVE_FILE]);
    assert_wrong_arch(
        TarteAdapter.detect(&x64),
        Architecture::X86,
        Architecture::X64,
    );
}

#[test]
fn discover_resolves_caller_chain_with_lead_check() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x4000];

    let glyph = 0x00450000;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let slot_le = (slot as u32).to_le_bytes();

    bytes[0x0fc..0x100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes[0x120..0x126]
        .copy_from_slice(&[0xff, 0x15, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);

    bytes[0x4fc..0x500].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes[0x530..0x532].copy_from_slice(&[0x3c, 0x81]);
    let rel_call1 = (0x00400100isize - (0x00400560isize + 5)) as i32;
    bytes[0x560] = 0xe8;
    bytes[0x561..0x565].copy_from_slice(&rel_call1.to_le_bytes());

    bytes[0x8fc..0x900].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    let rel_call2 = (0x00400500isize - (0x00400915isize + 5)) as i32;
    bytes[0x915] = 0xe8;
    bytes[0x916..0x91a].copy_from_slice(&rel_call2.to_le_bytes());

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = TarteAdapter.discover_with_iat(&input, Some(glyph));
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x500);
    assert_eq!(candidates[1].address, base + 0x900);

    let hp1: HookParam = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp1.offset, 8);
    assert_eq!(hp1.flags, HookType::CODEC_ANSI_BE);

    let hp2: HookParam = candidates[1]
        .config
        .hook_param(candidates[1].address)
        .unwrap();
    assert_eq!(hp2.offset, 20);
    assert_eq!(hp2.flags, HookType::CODEC_ANSI_BE);
}
