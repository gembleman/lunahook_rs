use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_four_mf_globs() {
    let adapter = SiglusOldAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["a.mfg", "b.mff", "c.mfm", "d.mfs"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["a.mfg", "b.mff"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_returns_slow_plus_fast_callers() {
    let adapter = SiglusOldAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x11c..0x120].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig = crate::discovery::BytePattern::must_parse(SLOW_SIG)
        .bytes()
        .to_vec();
    bytes[0x140..0x140 + sig.len()].copy_from_slice(&sig);

    bytes[0x1a0] = 0xe8;
    let target = 0x10120usize;
    let end = 0x10000 + 0x1a5;
    let rel = target.wrapping_sub(end) as i32;
    bytes[0x1a1..0x1a5].copy_from_slice(&rel.to_le_bytes());

    bytes[0x18c..0x190].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10120);
            assert_eq!(candidates[0].config.name, "Siglusold_slow");
            let slow_param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(slow_param.offset, 4);
            assert!(slow_param.flags.contains(HookType::USING_CHAR));
            assert!(slow_param.flags.contains(HookType::DATA_INDIRECT));

            let fast = candidates
                .iter()
                .any(|c| c.address == 0x10190 && c.config.name == "Siglusold_fast");
            assert!(fast, "expected a Siglusold_fast caller, got {candidates:?}");
            let fast_config = &candidates
                .iter()
                .find(|c| c.config.name == "Siglusold_fast")
                .unwrap()
                .config;
            let fast_param = fast_config.hook_param(0x10190).unwrap();
            assert_eq!(fast_param.codepage, 932);
            assert!(fast_param.flags.contains(HookType::USING_STRING));
            assert!(fast_param.text_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
