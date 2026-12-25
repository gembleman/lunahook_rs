use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence};

fn matching_export() -> ExportSymbol {
    ExportSymbol::new(MODULE, SYMBOL, 0x7ffe_0000)
}

#[test]
fn detect_matches_suika_exe_alone() {
    let adapter = Suika2Adapter::new();
    let evidence = DetectionEvidence::new(Architecture::X64, ["suika.exe"]);
    assert!(adapter.detected(&evidence));
}

#[test]
fn detect_matches_conf_config_txt_alone() {
    let adapter = Suika2Adapter::new();
    let evidence = DetectionEvidence::new(Architecture::X64, ["conf/config.txt"]);
    assert!(adapter.detected(&evidence));

    let cased = DetectionEvidence::new(Architecture::X64, [r"CONF\CONFIG.TXT"]);
    assert!(adapter.detected(&cased));
}

#[test]
fn detect_matches_when_both_present() {
    let adapter = Suika2Adapter::new();
    let evidence = DetectionEvidence::new(Architecture::X64, ["suika.exe", "conf/config.txt"]);
    assert!(adapter.detected(&evidence));
}

#[test]
fn detect_is_no_match_when_neither_file_is_present() {
    let adapter = Suika2Adapter::new();
    let unrelated = DetectionEvidence::new(Architecture::X64, ["base/game.dat"]);
    assert!(!adapter.detected(&unrelated));
    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert!(!adapter.detected(&none));
}

#[test]
fn detect_does_not_use_export_resolution() {
    let adapter = Suika2Adapter::new();
    let evidence = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert!(!adapter.detected(&evidence));

    let export = ExportEvidence::new(Architecture::X64, [matching_export()]);
    assert_eq!(
        adapter.discover(&export).candidates().len(),
        1,
        "discover must still resolve the export independent of detect"
    );
}

#[test]
fn discovery_returns_the_export_address_as_the_hook_address() {
    let adapter = Suika2Adapter::new();
    let export = matching_export();
    let expected_address = export.address;
    let data = ExportEvidence::new(Architecture::X64, [export]);
    let result = adapter.discover(&data);
    let candidates = result.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, expected_address);
    assert_eq!(candidates[0].config, adapter.config());
}

#[test]
fn discovery_is_no_match_when_export_is_absent() {
    let adapter = Suika2Adapter::new();
    let data = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(MODULE, "_wcsdup", 0x1000)],
    );
    assert_eq!(adapter.discover(&data), DiscoveryResult::NoMatch);
}
