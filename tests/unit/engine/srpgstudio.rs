use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence};

fn matching_export() -> ExportSymbol {
    ExportSymbol::new(MODULE, SYMBOL, 0x7780_0000)
}

#[test]
fn detect_requires_runtime_rts() {
    let adapter = SrpgStudioAdapter;
    let present = DetectionEvidence::new(Architecture::X86, ["runtime.rts"]);
    assert_eq!(adapter.detect(&present), DetectionResult::Match);
    let unrelated = DetectionEvidence::new(Architecture::X86, ["game.cpk"]);
    assert_eq!(adapter.detect(&unrelated), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn discovery_returns_the_export_address_as_the_hook_address() {
    let adapter = SrpgStudioAdapter;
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
    let adapter = SrpgStudioAdapter;
    let data = ExportEvidence::new(
        Architecture::X86,
        [
            ExportSymbol::new(MODULE, "SysFreeString", 0x1000),
            ExportSymbol::new("kernel32.dll", "SysAllocString", 0x2000),
        ],
    );
    assert_eq!(adapter.discover(&data), DiscoveryResult::NoMatch);
}
