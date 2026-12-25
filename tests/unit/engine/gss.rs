use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_only_when_all_files_exist() {
    let adapter = GssAdapter;
    let all = DetectionEvidence::new(
        Architecture::X86,
        [
            "Gss.exe",
            "scrdata.arc",
            "scrdata.bin",
            "OMDATA.arc",
            "OMBGM.arc",
        ],
    );
    assert_eq!(adapter.detect(&all), DetectionResult::Match);
    let cased = DetectionEvidence::new(
        Architecture::X86,
        [
            "GSS.EXE",
            "SCRDATA.ARC",
            "SCRDATA.BIN",
            "omdata.arc",
            "ombgm.arc",
        ],
    );
    assert_eq!(adapter.detect(&cased), DetectionResult::Match);
    let missing_last = DetectionEvidence::new(
        Architecture::X86,
        ["Gss.exe", "scrdata.arc", "scrdata.bin", "OMDATA.arc"],
    );
    assert_eq!(adapter.detect(&missing_last), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X86, ["game.exe"]);
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
    let wrong = DetectionEvidence::new(Architecture::X64, FILES.iter().copied());
    assert_wrong_arch(adapter.detect(&wrong), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_hooks_the_signature_match_with_stack_slot_2() {
    let adapter = GssAdapter;
    let pat = BytePattern::must_parse(SIG);
    assert_eq!(pat.bytes().len(), 24, "원본 s[]는 24바이트다");
    let mut bytes = vec![0x41; 0x400];
    let off = 0x180;
    for i in 0..pat.len() {
        bytes[off + i] = if pat.mask()[i] == u8::MAX {
            pat.bytes()[i]
        } else {
            0x99
        };
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    match adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])) {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10000 + off);
            let config = candidates[0].config;
            assert_eq!(config.name, "GSS_Layout");
            assert_eq!(
                config.hook_type,
                HookType::USING_STRING | HookType::FULL_STRING
            );
            assert_eq!(
                config.extraction.source,
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
            );
            assert!(config.filter.is_some());
            assert!(config.text_fun.is_none());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_converts_literal_backslash_n_to_newline() {
    let hp = HookParam::default();
    let run = |input: &[u8]| {
        let mut buf = FilterBuffer::from_bytes(input);
        buf.set_shiftjis(true);
        gss_filter(&mut buf, &hp);
        buf.into_bytes()
    };
    assert_eq!(run(b"a\nb\n\nc"), b"a\nb\n\nc");
    assert_eq!(run(b"plain"), b"plain");
    assert_eq!(run(b"a\nb"), b"a\nb");
    assert_eq!(run(b"a\\nb"), b"a\nb");
    assert_eq!(run(b"\x95\x5cn"), b"\x95\x5cn");
    assert_eq!(run(b"\x95\x5c\\n"), b"\x95\x5c\n");
    assert_eq!(run(b"\x82\xa0\n\x82\xa2"), b"\x82\xa0\n\x82\xa2");
    assert!(run(b"").is_empty());
}

#[test]
fn discover_is_no_match_without_signature_or_in_non_executable_range() {
    let adapter = GssAdapter;
    let range = ScanRange::new(0x10000, vec![0x41; 0x400], true).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );
    let pat = BytePattern::must_parse(SIG);
    let mut bytes = vec![0x41; 0x400];
    bytes[0x100..0x100 + pat.len()].copy_from_slice(pat.bytes());
    let data = ScanRange::new(0x10000, bytes, false).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![data])),
        DiscoveryResult::NoMatch
    );
}
