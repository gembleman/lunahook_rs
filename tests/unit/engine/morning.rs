use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_ttd() {
    let adapter = MorningAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["a.ttd"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["a.dat"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_hooks_decoded_register_only_with_signed_jump() {
    let adapter = MorningAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x100..0x108].copy_from_slice(&[0x8A, 0x03, 0x81, 0x4E, 0x81, 0x00, 0x00, 0x00]);
    bytes[0x108] = 0x7c;

    bytes[0x140..0x148].copy_from_slice(&[0x8A, 0x03, 0x81, 0x4E, 0x81, 0x00, 0x00, 0x00]);
    bytes[0x148] = 0x41;

    bytes[0x180..0x188].copy_from_slice(&[0x8A, 0x04, 0x81, 0x4E, 0x81, 0x00, 0x00, 0x00]);
    bytes[0x188] = 0x7e;

    bytes[0x1c0..0x1c7].copy_from_slice(&[0x8A, 0x06, 0x00, 0x81, 0x00, 0x00, 0x00]);
    bytes[0x1c7] = 0x7f;

    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            let ebx = candidates
                .iter()
                .find(|c| c.address == 0x10100)
                .expect("the ebx match is hooked");
            let param = ebx.config.hook_param(ebx.address).unwrap();
            assert_eq!(param.offset, Register::Ebx.reg_offset());
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            let esi = candidates
                .iter()
                .find(|c| c.address == 0x101c0)
                .expect("the esi match is hooked");
            let param = esi.config.hook_param(esi.address).unwrap();
            assert_eq!(param.offset, Register::Esi.reg_offset());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
