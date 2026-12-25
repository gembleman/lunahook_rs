use super::*;
use crate::engine::test_support::{assert_wrong_arch, executable};
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_both_directory_globs() {
    let adapter = ChunsoftAdapter::new();
    let both = DetectionEvidence::new(Architecture::X64, ["piyolx/script.dat", "piyo/voice.bin"]);
    assert_eq!(adapter.detect(&both), DetectionResult::Match);

    let one_only = DetectionEvidence::new(Architecture::X64, ["piyolx/script.dat"]);
    assert_eq!(adapter.detect(&one_only), DetectionResult::NoMatch);

    let wrong_dir = DetectionEvidence::new(Architecture::X64, ["piyolx/a.dat", "other/b.bin"]);
    assert_eq!(adapter.detect(&wrong_dir), DetectionResult::NoMatch);

    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn x86_is_explicitly_unsupported() {
    let input = DetectionEvidence::new(Architecture::X86, ["piyolx/a", "piyo/b"]);
    assert_wrong_arch(
        ChunsoftAdapter::new().detect(&input),
        Architecture::X64,
        Architecture::X86,
    );
}

#[test]
fn discover_walks_back_to_read_pattern_and_hooks_it() {
    let mut bytes = vec![0x41u8; 0x80];
    bytes[0x10..0x10 + CHUNSOFT_READ.len()].copy_from_slice(&CHUNSOFT_READ);
    bytes[0x50..0x50 + CHUNSOFT_SWITCH.len()].copy_from_slice(&CHUNSOFT_SWITCH);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = ChunsoftAdapter::new()
        .discover(&input)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1010);
    assert_eq!(candidates[0].config.name, "Chunsoft");
    assert_eq!(candidates[0].config.hook_type, HookType::USING_STRING);
}

#[test]
fn discover_fails_when_read_pattern_is_out_of_back_window() {
    let mut bytes = vec![0x41u8; 0x200];
    bytes[0x10..0x10 + CHUNSOFT_READ.len()].copy_from_slice(&CHUNSOFT_READ);
    bytes[0x150..0x150 + CHUNSOFT_SWITCH.len()].copy_from_slice(&CHUNSOFT_SWITCH);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    assert_eq!(
        ChunsoftAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn filter_dedupes_repeats_and_keeps_two_bytes() {
    let hp = HookParam::new(0);

    let mut first = FilterBuffer::from_bytes(b"\x82\xa0hello");
    chunsoft_filter(&mut first, &hp);
    assert_eq!(first.as_bytes(), b"\x82\xa0");

    let mut repeat = FilterBuffer::from_bytes(b"\x82\xa0hello");
    chunsoft_filter(&mut repeat, &hp);
    assert!(repeat.is_empty());

    let mut next = FilterBuffer::from_bytes(b"\x83\x5eother");
    chunsoft_filter(&mut next, &hp);
    assert_eq!(next.as_bytes(), b"\x83\x5e");

    let mut repeat_next = FilterBuffer::from_bytes(b"\x83\x5eother");
    chunsoft_filter(&mut repeat_next, &hp);
    assert!(repeat_next.is_empty());
}
