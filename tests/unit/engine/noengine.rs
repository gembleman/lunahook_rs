use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn adv_player_hd_blocks_on_advhd_files() {
    let adapter = AdvPlayerHDAdapter;
    for file in ["AdvHD.exe", "AdvHD.dll"] {
        let input = DetectionEvidence::new(Architecture::X86, vec![file]);
        assert_eq!(adapter.detect(&input), DetectionResult::Match);
    }
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);

    let scan = ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]);
    assert_eq!(adapter.discover(&scan), DiscoveryResult::NoMatch);
}

#[test]
fn dpm_blocks_on_data_cg_dpm() {
    let adapter = DpmAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["data_cg.dpm"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn escude_ignore_blocks_on_resource_trio() {
    let adapter = EscudeIgnoreAdapter;
    for file in ["gfx.bin", "snd.bin", "voc.bin"] {
        let input = DetectionEvidence::new(Architecture::X86, vec![file]);
        assert_eq!(adapter.detect(&input), DetectionResult::Match);
    }
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn chartreux_blocks_on_the_copyright_resource() {
    let text: Vec<u8> = "Chartreux Inc."
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let input =
        DetectionEvidence::new(Architecture::X86, vec!["game.exe"]).with_resource_bytes(text);
    assert_eq!(ChartreuxAdapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(ChartreuxAdapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn patisserie_needs_both_files() {
    let files = ["dingir/data/bg.bin", "dingir/data/abb/a.abb"];
    let input = DetectionEvidence::new(Architecture::X86, files);
    assert_eq!(PatisserieAdapter.detect(&input), DetectionResult::Match);
    let one_file = DetectionEvidence::new(Architecture::X86, [files[0]]);
    assert_eq!(
        PatisserieAdapter.detect(&one_file),
        DetectionResult::NoMatch
    );
}

#[test]
fn old_system40_blocks_on_its_ini() {
    let input = DetectionEvidence::new(Architecture::X86, vec!["System40.ini"]);
    assert_eq!(OldSystem40IniAdapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(
        OldSystem40IniAdapter.detect(&other),
        DetectionResult::NoMatch
    );
}
