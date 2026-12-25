use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_ainfo_and_comnarc_and_all_set() {
    let adapter = NextonAdapter;

    let input_ainfo = DetectionEvidence::new(Architecture::X86, vec!["aInfo.db"]);
    assert_eq!(adapter.detect(&input_ainfo), DetectionResult::Match);

    let input_comn = DetectionEvidence::new(Architecture::X86, vec!["comnArc.arc"]);
    assert_eq!(adapter.detect(&input_comn), DetectionResult::Match);

    let input_all = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "cfg.cfg",
            "SystemConfig.exe",
            "data.arc",
            "se_000.arc",
            "voice_000.arc",
        ],
    );
    assert_eq!(adapter.detect(&input_all), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["other.arc"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["aInfo.db"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_nexton_primary_signature() {
    let adapter = NextonAdapter;
    let mut code = vec![0x90; 0x10];
    let sig_bytes = [
        0x57, 0x8b, 0xc3, 0xe8, 0x11, 0x22, 0x33, 0x44, 0x89, 0x44, 0x24, 0x18, 0x85, 0xc0, 0x0f,
        0x84, 0xaa, 0xbb, 0xcc, 0xdd,
    ];
    code.extend_from_slice(&sig_bytes);
    code.extend_from_slice(&[0x90; 0x10]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "NEXTON");
    assert_eq!(candidates[0].address, 0x00400010 + 8);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Edi)
    );
    assert_eq!(
        candidates[0].config.split,
        Some(SplitSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            indirect: None,
        })
    );
}
