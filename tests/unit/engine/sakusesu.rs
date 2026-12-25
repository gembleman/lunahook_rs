use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_script_afs_glob() {
    let adapter = SakusesuAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["SCRIPT/x.AFS"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["x.AFS"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_classifier_and_in_window_caller() {
    let adapter = SakusesuAdapter;
    let mut bytes = vec![0x41; 0x600];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    bytes[0x110..0x113].copy_from_slice(&[0x3c, 0xa0, 0x73]);

    bytes[0x1ec..0x1f0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    bytes[0x200] = 0xe8;
    let rel = (0x100u32.wrapping_sub(0x205)) as i32;
    bytes[0x201..0x205].copy_from_slice(&rel.to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            let addrs: Vec<usize> = candidates.iter().map(|c| c.address).collect();
            assert!(addrs.contains(&(0x10000 + 0x100)));
            assert!(addrs.contains(&(0x10000 + 0x1f0)));
            assert_eq!(candidates[0].config.name, "sakusesu");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
