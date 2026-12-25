use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_matches_any_of_the_three_file_groups() {
    let adapter = PensilAdapter;
    let ok_any = DetectionEvidence::new(Architecture::X86, ["PSetup.exe"]);
    assert_eq!(adapter.detect(&ok_any), DetectionResult::Match);
    let ok_movie = DetectionEvidence::new(Architecture::X86, ["MovieTexture.dll"]);
    assert_eq!(adapter.detect(&ok_movie), DetectionResult::Match);
    let ok_all = DetectionEvidence::new(
        Architecture::X86,
        [
            "archive.dat",
            "bgm.dat",
            "se.dat",
            "voice.dat",
            "save/syssave.dat",
        ],
    );
    assert_eq!(adapter.detect(&ok_all), DetectionResult::Match);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    let resource = none.with_resource_strings(["2RM", "Adventure Engine"]);
    assert_eq!(adapter.detect(&resource), DetectionResult::Match);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn all_five_halves_resolve_over_synthetic_ranges() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x90u8; 0x4000];

    let primary = crate::discovery::BytePattern::must_parse(SIG_SCENARIO);
    for (i, b) in primary.bytes().iter().enumerate() {
        bytes[0x200 + i] = *b;
    }
    bytes[0x1fc..0x200].copy_from_slice(&[0xcc; 4]);

    let other = crate::discovery::BytePattern::must_parse(SIG_OTHER);
    for (i, b) in other.bytes().iter().enumerate() {
        bytes[0x300 + i] = *b;
    }
    bytes[0x2fc..0x300].copy_from_slice(&[0xcc; 4]);

    bytes[0x500..0x504].copy_from_slice(&0x6381u32.to_le_bytes());
    bytes[0x4fc..0x500].copy_from_slice(&[0xcc; 4]);

    let two_rm = crate::discovery::BytePattern::must_parse(SIG_2RM);
    for (i, b) in two_rm.bytes().iter().enumerate() {
        bytes[0x700 + i] = *b;
    }

    let abalone = crate::discovery::BytePattern::must_parse(SIG_ABALONE);
    for (i, b) in abalone.bytes().iter().enumerate() {
        bytes[0x900 + i] = *b;
    }
    bytes[0x8fc..0x900].copy_from_slice(&[0xcc; 4]);

    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    let res = PensilAdapter.discover(&input);
    let candidates = res.candidates();
    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert!(names.contains(&"EmbedPensil"));
    assert!(names.contains(&"EmbedPensilChoice"));
    assert!(names.contains(&"Pensil"));
    assert!(names.contains(&"2RM"));
    assert!(names.contains(&"abalone"));

    let two_rm_candidate = candidates
        .iter()
        .find(|c| c.config.name == "2RM")
        .expect("2RM candidate");
    assert_eq!(two_rm_candidate.address, base + 0x700 + ADDR_OFFSET_2RM);
    let hp = two_rm_candidate
        .config
        .hook_param(two_rm_candidate.address)
        .unwrap();
    assert_eq!(hp.offset, -36);
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
}

#[test]
fn filter_collapses_ruby_braces_to_surface() {
    let input = "\\{軌道護符|サテラ\\}が封じられる";
    let mut buf = FilterBuffer::from_bytes(input.as_bytes());
    pensil_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), "軌道護符が封じられる".as_bytes());
}
