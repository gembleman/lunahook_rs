use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_seven_sg_px_kaf_files() {
    let adapter = AniSeedAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "bg/a.sg",
            "chr/a.sg",
            "event/a.sg",
            "music/a.px",
            "oneshot/a.px",
            "script/a.kaf",
            "system/a.sg",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "bg/a.sg",
            "chr/a.sg",
            "event/a.sg",
            "music/a.px",
            "oneshot/a.px",
            "script/a.kaf",
        ],
    );
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn discover_anchors_on_textout_iat_dispatch_and_checks_sjis_body() {
    let adapter = AniSeedAdapter;
    let mut bytes = vec![0x41; 0x400];
    let textout = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, textout);

    bytes[0x1dc..0x1e0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let slot_le = (slot as u32).to_le_bytes();
    bytes[0x200..0x206]
        .copy_from_slice(&[0xff, 0x15, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);

    let check = crate::discovery::BytePattern::must_parse(CHECK_SIG);
    for (i, b) in check.bytes().iter().enumerate() {
        bytes[0x1e0 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(textout),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x101e0);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert_eq!(param.codepage, 932);
            assert!(param.flags.contains(HookType::USING_CHAR));
            assert!(param.flags.contains(HookType::DATA_INDIRECT));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_rejects_without_sjis_body_and_without_export() {
    let adapter = AniSeedAdapter;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x1dc..0x1e0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let textout = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, textout);
    let slot_le = (slot as u32).to_le_bytes();
    bytes[0x200..0x206]
        .copy_from_slice(&[0xff, 0x15, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range.clone(), range.clone()]),
        Some(textout),
    );
    assert!(matches!(out, DiscoveryResult::NoMatch));

    let out_none = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range.clone()]),
        None,
    );
    assert!(matches!(out_none, DiscoveryResult::NoMatch));
}

#[test]
fn filter_drops_bracket_pair_only() {
    use crate::filters::FilterBuffer;
    let hp = HookParam::default();

    let mut left = FilterBuffer::from_bytes(b"\x81\x75");
    aniseed_filter(&mut left, &hp);
    assert_eq!(left.as_bytes(), b"\x81\x75");

    let mut right = FilterBuffer::from_bytes(b"\x81\x76");
    aniseed_filter(&mut right, &hp);
    assert!(right.as_bytes().is_empty());

    let mut alone = FilterBuffer::from_bytes(b"\x81\x76");
    aniseed_filter(&mut alone, &hp);
    assert_eq!(alone.as_bytes(), b"\x81\x76");

    let mut text = FilterBuffer::from_bytes(b"abc");
    aniseed_filter(&mut text, &hp);
    assert_eq!(text.as_bytes(), b"abc");
}
