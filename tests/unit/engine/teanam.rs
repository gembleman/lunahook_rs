use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_string_file_info_substring_only() {
    let adapter = TeanamAdapter;
    let hit = DetectionEvidence::new(Architecture::X86, ["game.exe"])
        .with_string_file_info(["TEANAM", "D.O. corp."]);
    assert_eq!(adapter.detect(&hit), DetectionResult::Match);
    let wrong_value =
        DetectionEvidence::new(Architecture::X86, ["game.exe"]).with_string_file_info(["Other"]);
    assert_eq!(adapter.detect(&wrong_value), DetectionResult::NoMatch);
    let elsewhere =
        DetectionEvidence::new(Architecture::X86, ["game.exe"]).with_resource_strings(["TEANAM"]);
    assert_eq!(adapter.detect(&elsewhere), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X86, ["TEANAM"]);
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
    let wrong =
        DetectionEvidence::new(Architecture::X64, ["game.exe"]).with_string_file_info(["TEANAM"]);
    assert_wrong_arch(adapter.detect(&wrong), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_hooks_the_signature_match_with_stack_slot_3() {
    let adapter = TeanamAdapter;
    let pat = BytePattern::must_parse(SIG);
    assert_eq!(pat.bytes().len(), 40, "원본 bytes[]는 40바이트다");
    let mut bytes = vec![0x41; 0x400];
    let off = 0x180;
    for i in 0..pat.len() {
        if pat.mask()[i] == u8::MAX {
            bytes[off + i] = pat.bytes()[i];
        } else {
            bytes[off + i] = 0x99;
        }
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    match adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])) {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10000 + off);
            let config = candidates[0].config;
            assert_eq!(config.name, "TEANAM");
            assert_eq!(config.hook_type, HookType::USING_STRING);
            assert_eq!(
                config.extraction.source,
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3)))
            );
            assert!(config.filter.is_none());
            assert!(config.text_fun.is_none());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_is_no_match_without_signature_or_in_non_executable_range() {
    let adapter = TeanamAdapter;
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
