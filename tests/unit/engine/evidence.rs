use super::*;
use crate::engine::{Architecture, DetectionEvidence};

#[test]
fn yox_glob_matches_directory_plus_suffix_shape() {
    let glob = FileGlob::yox();
    let evidence = DetectionEvidence::new(Architecture::X64, ["base/game.DAT", "other/x.dat"]);
    assert!(glob.matches_any(&evidence));

    let wrong = DetectionEvidence::new(Architecture::X64, ["base/readme.txt"]);
    assert!(!glob.matches_any(&wrong));

    let near_misses = DetectionEvidence::new(
        Architecture::X64,
        [
            "C:/game/base/game.dat",
            "base/nested/game.dat",
            "base/../game.dat",
            "other/game.dat",
            "base/game.dat.bak",
        ],
    );
    assert!(!glob.matches_any(&near_misses));
}

#[test]
fn typemoon_glob_matches_filename_only_prefix_suffix_shape() {
    let glob = FileGlob::typemoon();
    let evidence = DetectionEvidence::new(Architecture::X64, ["data1.hfa"]);
    assert!(glob.matches_any(&evidence));

    let cased = DetectionEvidence::new(Architecture::X64, ["DATA99.HFA"]);
    assert!(glob.matches_any(&cased));

    let no_evidence = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert!(!glob.matches_any(&no_evidence));

    let near_misses = DetectionEvidence::new(
        Architecture::X64,
        [
            "notdata1.hfa",
            "data1.txt",
            "sub/data1.hfa",
            "C:/game/data1.hfa",
            "data.hfa",
        ],
    );
    assert!(!glob.matches_any(&near_misses));
}
