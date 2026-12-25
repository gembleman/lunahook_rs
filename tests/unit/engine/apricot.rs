use super::*;
use crate::engine::{DetectionEvidence, EngineAdapter, ScanEvidence, ScanRange};

#[test]
fn detect_last_matches_arc_dat_but_never_discovers() {
    let adapter = ApricotLastAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["arc.dat"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["arc.a00"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
    let scan = ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn apricot_matches_arc_a_glob() {
    let adapter = ApricotAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["arc.a00"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["arcb00"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
    let scan = ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
}

#[test]
fn apricot_old_matches_any_dat_trio() {
    let adapter = ApricotOldAdapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "adv.dat",
            "bgm.dat",
            "map.dat",
            "minichara.dat",
            "minigame.dat",
            "SCENARIO.dat",
            "SE.dat",
            "std.dat",
            "system.dat",
            "voice.dat",
        ],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["adv.dat", "bgm.dat", "map.dat"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}
