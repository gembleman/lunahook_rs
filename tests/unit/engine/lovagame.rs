use super::*;
use crate::engine::DetectionEvidence;

#[test]
fn detect_requires_both_helper_process_files() {
    let adapter = LovagameAdapter;
    let ok = DetectionEvidence::new(
        Architecture::X86,
        ["UE3ShaderCompileWorker.exe", "awesomium_process.exe"],
    );
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);

    let partial = DetectionEvidence::new(Architecture::X86, ["UE3ShaderCompileWorker.exe"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}
