use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence};

fn matching_export() -> ExportSymbol {
    ExportSymbol::new(MODULE, SYMBOL, 0x77e0_0000)
}

#[test]
fn detect_requires_all_nine_acv_files() {
    let adapter = TamasoftAdapter;
    let complete = DetectionEvidence::new(
        Architecture::X86,
        FILE_EVIDENCE.iter().map(|f| f.to_string()),
    );
    assert_eq!(adapter.detect(&complete), DetectionResult::Match);

    let incomplete = DetectionEvidence::new(
        Architecture::X86,
        FILE_EVIDENCE[..FILE_EVIDENCE.len() - 1]
            .iter()
            .map(|f| f.to_string()),
    );
    assert_eq!(adapter.detect(&incomplete), DetectionResult::NoMatch);

    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn discovery_returns_the_export_address_as_the_hook_address() {
    let adapter = TamasoftAdapter;
    let export = matching_export();
    let expected_address = export.address;
    let data = ExportEvidence::new(Architecture::X86, [export]);
    let result = adapter.discover(&data);
    let candidates = result.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, expected_address);
    assert_eq!(candidates[0].config, adapter.config());
}

#[test]
fn discovery_is_no_match_when_export_is_absent() {
    let adapter = TamasoftAdapter;
    let data = ExportEvidence::new(
        Architecture::X86,
        [ExportSymbol::new(MODULE, "TextOutW", 0x1000)],
    );
    assert_eq!(adapter.discover(&data), DiscoveryResult::NoMatch);
}
