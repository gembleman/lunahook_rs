use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_yanesdk_dll() {
    let adapter = Ab2TryAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Yanesdk.dll"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_never_attaches() {
    let adapter = Ab2TryAdapter;
    let scan = ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
}
