use super::*;
use crate::engine::DetectionEvidence;

#[test]
fn detect_is_documented_no_match() {
    let adapter = RScriptAdapter;

    let input = DetectionEvidence::new(
        Architecture::X86,
        vec!["grpe\\a.lim", "grps\\b.lim", "grpo\\c.lim", "scr\\d.gsc"],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::NoMatch);
    let resource = input.clone().with_resource_strings(["RScript"]);
    assert_eq!(adapter.detect(&resource), DetectionResult::Match);
    let wrong_arch = DetectionEvidence::new(Architecture::X64, [] as [&str; 0]);
    if let DetectionResult::Unsupported { required, .. } = adapter.detect(&wrong_arch) {
        assert_eq!(required, Architecture::X86);
    } else {
        panic!("expected Unsupported for x64");
    }
}
