use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn signature_bytes() -> Vec<u8> {
    let pat = BytePattern::must_parse(SIG);
    (0..pat.len())
        .map(|i| {
            if pat.mask()[i] == u8::MAX {
                pat.bytes()[i]
            } else {
                0x99
            }
        })
        .collect()
}

#[test]
fn detect_matches_string_file_info_only() {
    let adapter = TeriosAdapter;
    let hit = DetectionEvidence::new(Architecture::X86, ["game.exe"])
        .with_string_file_info(["TERIOS", "HappyBell"]);
    assert_eq!(adapter.detect(&hit), DetectionResult::Match);
    let wrong_value =
        DetectionEvidence::new(Architecture::X86, ["game.exe"]).with_string_file_info(["Other"]);
    assert_eq!(adapter.detect(&wrong_value), DetectionResult::NoMatch);
    let elsewhere =
        DetectionEvidence::new(Architecture::X86, ["game.exe"]).with_resource_strings(["TERIOS"]);
    assert_eq!(adapter.detect(&elsewhere), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X86, ["TERIOS"]);
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
    let wrong =
        DetectionEvidence::new(Architecture::X64, ["game.exe"]).with_string_file_info(["TERIOS"]);
    assert_wrong_arch(adapter.detect(&wrong), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_hooks_the_function_start_with_eax() {
    let adapter = TeriosAdapter;
    assert_eq!(BytePattern::must_parse(SIG).bytes().len(), 26);
    let mut bytes = vec![0x41; 0x400];
    bytes[0x100..0x103].copy_from_slice(&[0x55, 0x8B, 0xEC]);
    let sig = signature_bytes();
    bytes[0x180..0x180 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    match adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])) {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            let config = candidates[0].config;
            assert_eq!(config.name, "TERIOS");
            assert_eq!(config.hook_type, HookType::USING_STRING);
            assert_eq!(
                config.extraction.source,
                ExtractionSource::Register(Register::Eax)
            );
            assert!(config.filter.is_some());
            assert!(config.text_fun.is_none());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_clears_only_when_first_two_bytes_are_ascii() {
    let hp = HookParam::default();
    let run = |input: &[u8]| {
        let mut buf = FilterBuffer::from_bytes(input);
        terios_filter(&mut buf, &hp);
        buf.into_bytes()
    };
    assert!(run(b"Hello").is_empty());
    assert!(run(b"A").is_empty());
    assert!(run(b"").is_empty());
    assert_eq!(run(b"A\x82\xa0"), b"A\x82\xa0");
    assert_eq!(run(b"\x82\xa0AB"), b"\x82\xa0AB");
    assert_eq!(run(b"A\xe3\x81"), b"A\xe3\x81");
}

#[test]
fn discover_is_no_match_without_signature_funcstart_or_executable_range() {
    let adapter = TeriosAdapter;
    let range = ScanRange::new(0x10000, vec![0x41; 0x400], true).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );
    let sig = signature_bytes();
    let mut no_start = vec![0x41; 0x400];
    no_start[0x180..0x180 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, no_start.clone(), true).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );
    no_start[0x100..0x103].copy_from_slice(&[0x55, 0x8B, 0xEC]);
    let data = ScanRange::new(0x10000, no_start, false).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![data])),
        DiscoveryResult::NoMatch
    );
}
