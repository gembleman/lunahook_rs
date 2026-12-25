use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_check_mdx() {
    let adapter = TencoAdapter;
    let input_mdx = DetectionEvidence::new(Architecture::X86, vec!["Check.mdx"]);
    assert_eq!(adapter.detect(&input_mdx), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["data.bin"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["Check.mdx"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_lwscript_and_tenco_signatures() {
    let adapter = TencoAdapter;
    let mut code = vec![0x90; 0x10];

    let sig_tenco = [
        0x8d, 0x5c, 0x24, 0x24, 0xe8, 0x11, 0x22, 0x33, 0x44, 0xe9, 0x55, 0x66,
    ];
    let off_tenco = code.len();
    code.extend_from_slice(&sig_tenco);
    code.extend_from_slice(&[0x90; 0x20]);

    let sig_lw = [
        0x8b, 0x44, 0x24, 0x04, 0x8b, 0x4c, 0x24, 0x08, 0x50, 0x51, 0xe8, 0x11, 0x22, 0x33, 0x44,
        0x83, 0xc4, 0x08,
    ];
    let off_lw = code.len();
    code.extend_from_slice(&sig_lw);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);

    assert_eq!(candidates[0].config.name, "Tenco");
    assert_eq!(candidates[0].address, 0x00400000 + off_tenco);

    assert_eq!(candidates[1].config.name, "LWScript");
    assert_eq!(candidates[1].address, 0x00400000 + off_lw);
}
