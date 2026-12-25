use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_all_four_bin_files() {
    let adapter = SpeedAdapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec!["bgm.bin", "cg.bin", "se.bin", "vo.bin"],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["bgm.bin", "se.bin"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    let wrong_arch = DetectionEvidence::new(Architecture::X64, vec!["bgm.bin"]);
    if let DetectionResult::Unsupported { required, .. } = adapter.detect(&wrong_arch) {
        assert_eq!(required, Architecture::X86);
    } else {
        panic!("expected Unsupported for x64");
    }
}

#[test]
fn no_export_reports_no_match() {
    let adapter = SpeedAdapter;
    let scan = ScanEvidence::new(Architecture::X86, vec![]);
    assert_eq!(
        adapter.discover_with_export(&scan, None),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn export_dispatch_chain_resolves_enclosing_stack1() {
    let adapter = SpeedAdapter;
    let drawtexta = 0x7f00_5566usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, drawtexta);
    let mut bytes = vec![0x41; 0x400];

    bytes[0x80] = 0x8b;
    bytes[0x81] = 0x35;
    bytes[0x82..0x86].copy_from_slice(&(slot as u32).to_le_bytes());

    let s1 = crate::discovery::BytePattern::must_parse(SIG1)
        .bytes()
        .to_vec();
    bytes[0x90..0x90 + s1.len()].copy_from_slice(&s1);
    let s2 = crate::discovery::BytePattern::must_parse(SIG2)
        .bytes()
        .to_vec();
    bytes[0x95..0x95 + s2.len()].copy_from_slice(&s2);
    let s3 = crate::discovery::BytePattern::must_parse(SIG3)
        .bytes()
        .to_vec();
    bytes[0xa0..0xa0 + s3.len()].copy_from_slice(&s3);
    let s4 = crate::discovery::BytePattern::must_parse(SIG4)
        .bytes()
        .to_vec();
    bytes[0xa6..0xa6 + s4.len()].copy_from_slice(&s4);

    bytes[0x6c..0x70].fill(0xcc);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(drawtexta),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x70);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
            assert_eq!(candidates[0].config.name, "Speed");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn missing_tail_signature_reports_no_hook() {
    let adapter = SpeedAdapter;
    let drawtexta = 0x7f00_5566usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, drawtexta);
    let mut bytes = vec![0x41; 0x400];
    bytes[0x80] = 0x8b;
    bytes[0x81] = 0x35;
    bytes[0x82..0x86].copy_from_slice(&(slot as u32).to_le_bytes());

    let s1 = crate::discovery::BytePattern::must_parse(SIG1)
        .bytes()
        .to_vec();
    bytes[0x90..0x90 + s1.len()].copy_from_slice(&s1);
    let s2 = crate::discovery::BytePattern::must_parse(SIG2)
        .bytes()
        .to_vec();
    bytes[0x95..0x95 + s2.len()].copy_from_slice(&s2);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(drawtexta),
    );
    assert_eq!(out, DiscoveryResult::NoMatch);
}
