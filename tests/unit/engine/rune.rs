use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_vorbis_acm_and_d_g() {
    let adapter = RuneAdapter;

    let input = DetectionEvidence::new(Architecture::X86, vec!["vorbis.acm", "data.d*.g*"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["vorbis.acm"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);

    let real = DetectionEvidence::new(Architecture::X86, vec!["vorbis.acm", "data1.g1"]);
    assert_eq!(adapter.detect(&real), DetectionResult::NoMatch);
}

#[test]
fn rune1_hooks_the_mbsinc_signature() {
    let adapter = RuneAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(RUNE1_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -8);
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
            assert_eq!(candidates[0].config.name, "RUNE");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn rune3_needs_all_three_validation_signatures() {
    let adapter = RuneAdapter;

    let mut bytes = vec![0x41; 0x400];
    bytes[0xfc..0x100].fill(0xcc);
    bytes[0x110..0x115].copy_from_slice(&[0x6a, 0x00, 0x6a, 0x01, 0x50]);
    bytes[0x118..0x11b].copy_from_slice(&[0x6a, 0x34, 0xe8]);
    bytes[0x120..0x125].copy_from_slice(&[0xc1, 0xe2, 0x10, 0x0b, 0xc2]);
    let anchor = crate::discovery::BytePattern::must_parse(RUNE3_ANCHOR)
        .bytes()
        .to_vec();
    bytes[0x140..0x140 + anchor.len()].copy_from_slice(&anchor);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
        }
        other => panic!("expected Found, got {other:?}"),
    }

    let mut bytes = vec![0x41; 0x400];
    bytes[0xfc..0x100].fill(0xcc);
    bytes[0x110..0x115].copy_from_slice(&[0x6a, 0x00, 0x6a, 0x01, 0x50]);
    bytes[0x118..0x11b].copy_from_slice(&[0x6a, 0x34, 0xe8]);

    let anchor = crate::discovery::BytePattern::must_parse(RUNE3_ANCHOR)
        .bytes()
        .to_vec();
    bytes[0x140..0x140 + anchor.len()].copy_from_slice(&anchor);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );
}
