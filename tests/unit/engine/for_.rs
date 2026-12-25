use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_five_files() {
    let adapter = ForAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["se", "info", "Grphic", "Data0_1", "mid/M01.MID"],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);

    let partial =
        DetectionEvidence::new(Architecture::X86, vec!["se", "info", "Grphic", "Data0_1"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_resolves_match_to_55_8b_ec_funcstart_within_0x200() {
    let adapter = ForAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x100] = 0x55;
    bytes[0x101] = 0x8b;
    bytes[0x102] = 0xec;
    bytes[0x220..0x23a].copy_from_slice(&[
        0x8B, 0x55, 0x08, 0x33, 0xC0, 0x66, 0x8B, 0x02, 0x3D, 0x5C, 0x6E, 0x00, 0x00, 0x75, 0x0B,
        0x8B, 0x4D, 0x08, 0x83, 0xC1, 0x02, 0x89, 0x4D, 0x08, 0xEB, 0x05,
    ]);

    bytes[0x1e0] = 0x55;
    bytes[0x1e1] = 0x8b;
    bytes[0x1e2] = 0xec;

    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x101e0);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::FULL_STRING));
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_no_match_without_signature() {
    let adapter = ForAdapter;
    let range = ScanRange::new(0x10000, vec![0x41; 0x100], true).unwrap();
    assert!(matches!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    ));
}
