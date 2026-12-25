use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_pfs_and_script_files() {
    let input_pfs = DetectionEvidence::new(Architecture::X86, ["data.pfs"]);
    assert_eq!(Artemis32Adapter.detect(&input_pfs), DetectionResult::Match);

    let input_files = DetectionEvidence::new(
        Architecture::X86,
        [
            "scenario/asbmacro.asb",
            "scenario/main.iet",
            "scenario/main/scene01.asb",
            "system/config.asb",
            "system/init.iet",
        ],
    );
    assert_eq!(
        Artemis32Adapter.detect(&input_files),
        DetectionResult::Match
    );
}

#[test]
fn artemis_text_sig_spans_the_full_jge_displacement() {
    assert_eq!(
        crate::discovery::BytePattern::must_parse(ARTEMIS_TEXT_SIG).len(),
        20
    );
    let mut data = vec![0xcc; 8];
    data.extend_from_slice(&[
        0x0f, 0xb6, 0x45, 0x08, 0x83, 0xf0, 0x20, 0x2d, 0xa1, 0x00, 0x00, 0x00, 0x83, 0xf8, 0x3c,
        0x73, 0x34, 0x12, 0x00, 0x00,
    ]);
    data.push(0xcc);
    assert_eq!(
        crate::discovery::BytePattern::must_parse(ARTEMIS_TEXT_SIG).find(&data),
        Some(8)
    );
}

#[test]
fn discover_matches_artemis1_sig() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    let sig1 = [0x83, 0xc4, 0x0c, 0x0f, 0xb6, 0xc0, 0x85, 0xc0, 0x75, 0x0e];
    bytes[0x100..0x100 + sig1.len()].copy_from_slice(&sig1);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Artemis32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Ecx.reg_offset());
    assert_eq!(hp.split, 20);
    assert_eq!(
        hp.flags,
        HookType::NO_CONTEXT | HookType::DATA_INDIRECT | HookType::USING_SPLIT
    );
}
