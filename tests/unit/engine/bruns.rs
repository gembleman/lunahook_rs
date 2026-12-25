use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence, ExportSymbol, ScanEvidence, ScanRange};

#[test]
fn detect_matches_args_txt_or_bruns_exe() {
    let adapter = BrunsAdapter;
    let input_args = DetectionEvidence::new(Architecture::X86, vec!["args.txt"]);
    assert_eq!(adapter.detect(&input_args), DetectionResult::Match);

    let input_exe = DetectionEvidence::new(Architecture::X86, vec!["bruns.exe"]);
    assert_eq!(adapter.detect(&input_exe), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["other.txt"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["args.txt"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_full_locates_msvcp_export_and_bruns_sig() {
    let adapter = BrunsAdapter;
    let target_msvcp = 0x77081000;
    let mut code = vec![0x90; 0x10];

    let sig_bruns = [
        0x8b, 0x44, 0x24, 0x04, 0x8b, 0x4c, 0x24, 0x08, 0x50, 0x51, 0xe8, 0x11, 0x22, 0x33, 0x44,
        0x83, 0xc4, 0x08,
    ];
    let off_bruns = code.len();
    code.extend_from_slice(&sig_bruns);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol::new(
            MSVCP_MODULE,
            PUSH_BACK_SYMBOL,
            target_msvcp,
        )],
    );

    let res = adapter.discover_full(&input, Some(&exports));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);

    assert_eq!(candidates[0].config.name, "Bruns");
    assert_eq!(candidates[0].address, target_msvcp);

    assert_eq!(candidates[1].config.name, "Bruns");
    assert_eq!(candidates[1].address, 0x00400000 + off_bruns);
}
