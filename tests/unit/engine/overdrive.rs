use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_overdrive_files() {
    let adapter = OverdriveAdapter;
    let input_match = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "DATA/bgm.vfa",
            "DATA/grp.vfa",
            "DATA/SCR.arc",
            "DATA/snd.vfa",
        ],
    );
    assert_eq!(adapter.detect(&input_match), DetectionResult::Match);

    let input_missing =
        DetectionEvidence::new(Architecture::X86, vec!["DATA/bgm.vfa", "DATA/grp.vfa"]);
    assert_eq!(adapter.detect(&input_missing), DetectionResult::NoMatch);
}

#[test]
fn discover_matches_overdrive_signature() {
    let adapter = OverdriveAdapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0x56, 0x57, 0x8B, 0x7C, 0x24, 0x0C, 0x32, 0xC0, 0x85, 0xFF, 0x8B, 0xF1, 0x0F, 0x84, 0x10,
        0x00, 0x00, 0x00,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "OVERDRIVE");
    assert_eq!(candidates[0].address, 0x00400000 + off);
}
