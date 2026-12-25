use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_both_gate_files() {
    let adapter = CageAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["script.msb", "data1.ym"]
        )),
        DetectionResult::Match
    );

    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["script.msb"]
        )),
        DetectionResult::NoMatch
    );
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["data1.ym"])),
        DetectionResult::NoMatch
    );
}

#[test]
fn signature_hooks_enclosing_function_on_stack1() {
    let adapter = CageAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);

    bytes[0x1b8..0x1c0].fill(0xcc);
    bytes[0x1c0] = 0x55;
    bytes[0x1c1] = 0x8b;
    bytes[0x1c2] = 0xec;
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x1c0);
            assert_eq!(candidates[0].config.name, "Cage");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
