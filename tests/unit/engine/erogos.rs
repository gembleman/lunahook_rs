use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence};

fn matching_export() -> ExportSymbol {
    ExportSymbol::new(MODULE, SYMBOL, 0x77e0_0000)
}

#[test]
fn detect_requires_all_six_files() {
    let adapter = ErogosAdapter;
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
    let adapter = ErogosAdapter;
    let export = matching_export();
    let expected_address = export.address;
    let data = ExportEvidence::new(Architecture::X86, [export]);
    let result = adapter.discover(&data);
    let candidates = result.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, expected_address);
    assert_eq!(candidates[0].config, adapter.config());
}
