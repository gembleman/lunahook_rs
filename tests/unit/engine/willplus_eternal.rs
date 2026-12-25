use super::*;
use crate::engine::DetectionEvidence;
use crate::engine::test_support::assert_wrong_arch;

#[test]
fn detect_requires_string_file_info_and_data_rio_arc() {
    let adapter = WillPlusEternalAdapter;
    let both = DetectionEvidence::new(Architecture::X86, ["Data/Rio.arc"])
        .with_string_file_info(["Will Plus/ETERNAL"]);
    assert_eq!(adapter.detect(&both), DetectionResult::Match);

    let backslash = DetectionEvidence::new(Architecture::X86, ["Data\\Rio.arc"])
        .with_string_file_info(["Will Plus/ETERNAL"]);
    assert_eq!(adapter.detect(&backslash), DetectionResult::Match);

    let file_only = DetectionEvidence::new(Architecture::X86, ["Data/Rio.arc"]);
    assert_eq!(adapter.detect(&file_only), DetectionResult::NoMatch);

    let info_only = DetectionEvidence::new(Architecture::X86, ["Rio.arc"])
        .with_string_file_info(["Will Plus/ETERNAL"]);
    assert_eq!(adapter.detect(&info_only), DetectionResult::NoMatch);
}

#[test]
fn detect_ignores_string_only_in_resources() {
    let adapter = WillPlusEternalAdapter;
    let resource_only = DetectionEvidence::new(Architecture::X86, ["Data/Rio.arc"])
        .with_resource_strings(["Will Plus/ETERNAL"]);
    assert_eq!(adapter.detect(&resource_only), DetectionResult::NoMatch);
}

#[test]
fn detect_gates_x86() {
    let adapter = WillPlusEternalAdapter;
    let x64 = DetectionEvidence::new(Architecture::X64, ["Data/Rio.arc"])
        .with_string_file_info(["Will Plus/ETERNAL"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}
