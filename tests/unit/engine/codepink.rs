use super::*;
use crate::engine::config::{ExtractionSource, StackSlot, X86StackSlot};
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

const CODE_BASE: usize = 0x10000;
const DATA_BASE: usize = 0x20000;
const JOROSIN_FUNCTION_OFFSET: usize = 0x100;

fn sexfriend_bytes() -> Vec<u8> {
    let pat = BytePattern::must_parse(SEXFRIEND_SIG);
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

fn code_with_push(string_addr: usize) -> Vec<u8> {
    const PUSH_OFFSET: usize = 0x1A0;
    let mut bytes = vec![0x41; 0x400];
    bytes[JOROSIN_FUNCTION_OFFSET - 4..JOROSIN_FUNCTION_OFFSET].copy_from_slice(&[0xCC; 4]);
    bytes[PUSH_OFFSET] = 0x68;
    bytes[PUSH_OFFSET + 1..PUSH_OFFSET + 5].copy_from_slice(&(string_addr as u32).to_le_bytes());
    bytes
}

fn data_with_log() -> Vec<u8> {
    let mut bytes = vec![0x41; 0x100];
    bytes[0x40..0x40 + JOROSIN_LOG.len()].copy_from_slice(JOROSIN_LOG);
    bytes
}

fn jorosin_ranges() -> Vec<ScanRange> {
    vec![
        ScanRange::new(CODE_BASE, code_with_push(DATA_BASE + 0x40), true).unwrap(),
        ScanRange::new(DATA_BASE, data_with_log(), false).unwrap(),
    ]
}

fn sexfriend_range(executable: bool) -> ScanRange {
    let mut bytes = vec![0x41; 0x400];
    let sig = sexfriend_bytes();
    bytes[0x280..0x280 + sig.len()].copy_from_slice(&sig);
    ScanRange::new(0x30000, bytes, executable).unwrap()
}

fn discover(ranges: Vec<ScanRange>) -> DiscoveryResult {
    CodepinkAdapter.discover(&ScanEvidence::new(Architecture::X86, ranges))
}

#[test]
fn detect_requires_all_three_gpc_globs() {
    let adapter = CodepinkAdapter;
    let all = DetectionEvidence::new(
        Architecture::X86,
        ["CG/a.gpc", "DATA/b.gpc", "SCENARIO/c.gpc"],
    );
    assert_eq!(adapter.detect(&all), DetectionResult::Match);
    let missing = DetectionEvidence::new(Architecture::X86, ["CG/a.gpc", "DATA/b.gpc"]);
    assert_eq!(adapter.detect(&missing), DetectionResult::NoMatch);
    let wrong_dir =
        DetectionEvidence::new(Architecture::X86, ["CG/a.gpc", "DATA/b.gpc", "OTHER/c.gpc"]);
    assert_eq!(adapter.detect(&wrong_dir), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
    let wrong = DetectionEvidence::new(
        Architecture::X64,
        ["CG/a.gpc", "DATA/b.gpc", "SCENARIO/c.gpc"],
    );
    assert_wrong_arch(adapter.detect(&wrong), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_sexfriend_hooks_signature_with_stack_slot_1() {
    assert_eq!(BytePattern::must_parse(SEXFRIEND_SIG).bytes().len(), 41);
    match discover(vec![sexfriend_range(true)]) {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x30000 + 0x280);
            let config = candidates[0].config;
            assert_eq!(config.name, "SEXFRIEND");
            assert_eq!(config.hook_type, HookType::FULL_STRING);
            assert_eq!(
                config.extraction.source,
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
            );
            assert!(config.filter.is_some());
            assert!(config.text_fun.is_none());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_jorosin_hooks_enclosing_function_with_stack_slot_3() {
    match discover(jorosin_ranges()) {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, CODE_BASE + JOROSIN_FUNCTION_OFFSET);
            let config = candidates[0].config;
            assert_eq!(config.name, "JOROSIN");
            assert_eq!(config.hook_type, HookType::FULL_STRING);
            assert_eq!(
                config.extraction.source,
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3)))
            );
            assert!(config.filter.is_some());
            assert!(config.text_fun.is_none());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_returns_both_hooks_in_source_order() {
    let mut ranges = jorosin_ranges();
    ranges.push(sexfriend_range(true));
    match discover(ranges) {
        DiscoveryResult::Found(candidates) => {
            let names: Vec<_> = candidates.iter().map(|c| c.config.name).collect();
            assert_eq!(names, ["SEXFRIEND", "JOROSIN"]);
            assert_eq!(candidates[0].address, 0x30000 + 0x280);
            assert_eq!(candidates[1].address, CODE_BASE + JOROSIN_FUNCTION_OFFSET);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn jorosin_failure_keeps_the_sexfriend_hook() {
    let mut code = code_with_push(DATA_BASE + 0x40);
    code[JOROSIN_FUNCTION_OFFSET - 4..JOROSIN_FUNCTION_OFFSET].fill(0x41);
    let ranges = vec![
        ScanRange::new(CODE_BASE, code, true).unwrap(),
        ScanRange::new(DATA_BASE, data_with_log(), false).unwrap(),
        sexfriend_range(true),
    ];
    match discover(ranges) {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].config.name, "SEXFRIEND");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_is_no_match_without_signature_or_string_xref() {
    let blank = ScanRange::new(CODE_BASE, vec![0x41; 0x400], true).unwrap();
    assert_eq!(discover(vec![blank]), DiscoveryResult::NoMatch);
    let code_without_push = ScanRange::new(CODE_BASE, vec![0x41; 0x400], true).unwrap();
    let data = ScanRange::new(DATA_BASE, data_with_log(), false).unwrap();
    assert_eq!(
        discover(vec![code_without_push, data]),
        DiscoveryResult::NoMatch
    );
    let non_executable_push =
        ScanRange::new(CODE_BASE, code_with_push(DATA_BASE + 0x40), false).unwrap();
    let data = ScanRange::new(DATA_BASE, data_with_log(), false).unwrap();
    assert_eq!(
        discover(vec![non_executable_push, data]),
        DiscoveryResult::NoMatch
    );
    let wrong = ScanEvidence::new(Architecture::X64, vec![sexfriend_range(true)]);
    assert_eq!(
        CodepinkAdapter.discover(&wrong),
        DiscoveryResult::Unsupported {
            required: Architecture::X86,
            actual: Architecture::X64
        }
    );
}

#[test]
fn toggle_drops_every_other_call_starting_with_the_second() {
    let counter = AtomicUsize::new(0);
    let seq: Vec<bool> = (0..6).map(|_| drops_this_call(&counter)).collect();
    assert_eq!(seq, [false, true, false, true, false, true]);
}

#[test]
fn sexfriend_filter_drops_one_of_two_consecutive_calls() {
    let hp = HookParam::default();
    let run = || {
        let mut buf = FilterBuffer::from_bytes(b"ab@nc");
        sexfriend_filter(&mut buf, &hp);
        buf.into_bytes()
    };
    let mut outputs = [run(), run()];
    outputs.sort();
    assert_eq!(outputs[0], b"");
    assert_eq!(outputs[1], b"abc");
}

#[test]
fn sexfriend_clean_applies_the_four_steps_in_order() {
    assert_eq!(sexfriend_clean(b"abc@n@L15def"), b"\x81\x79abc\x81\x7adef");
    assert_eq!(sexfriend_clean(b"hello@n@L15"), b"\x81\x79hello\x81\x7a");
    assert_eq!(sexfriend_clean(b"a@nb"), b"ab");
    assert_eq!(sexfriend_clean(b"@L15"), b"@L15");
    assert_eq!(sexfriend_clean(b"\x87\x44\x87\x44"), b"!!!!");
    assert_eq!(
        sexfriend_clean(b"x@n@L15y@nz\x87\x44"),
        b"\x81\x79x\x81\x7ayz!!"
    );
    assert_eq!(
        sexfriend_clean(b"\x82\xa0@n@L15"),
        b"\x81\x79\x82\xa0\x81\x7a"
    );
    assert!(sexfriend_clean(b"").is_empty());
    assert_eq!(
        sexfriend_clean(b"\x83\x5c@n@L15\x81\x40n@n"),
        b"\x81\x79\x83\x5c\x81\x7a\x81\x40n"
    );
}

#[test]
fn jorosin_filter_strips_control_codes() {
    let hp = HookParam::default();
    let run = |input: &[u8]| {
        let mut buf = FilterBuffer::from_bytes(input);
        jorosin_filter(&mut buf, &hp);
        buf.into_bytes()
    };
    assert_eq!(run(b"@F4@B05name@F0text@n@C12more"), b"textmore");
    assert_eq!(run(b"@F4@B05a@F0x@F4@B05b@F0y"), b"xy");
    assert_eq!(run(b"@F1@B2hi@n"), b"hi");
    assert_eq!(run(b"\x82\xa0@n\x82\xa2"), b"\x82\xa0\x82\xa2");
    assert_eq!(run(b"@a1@F plain"), b"@a1@F plain");
    assert!(run(b"").is_empty());
}
