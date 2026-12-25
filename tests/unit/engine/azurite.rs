use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_eight_azurite_files() {
    let adapter = AzuriteAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "Data01",
            "Data02",
            "Grphic",
            "ih_ed",
            "ih_op",
            "SE",
            "Voice",
            "PCM/a.mp3",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["Data01", "Data02", "Grphic"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_resolves_ff15_dispatch_to_gated_function_start() {
    let adapter = AzuriteAdapter;
    let mut bytes = vec![0x41; 0x400];
    let textout = 0x7000_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(0x10000 - 0x1000, textout);
    let slot_le = (slot as u32).to_le_bytes();

    bytes[0x200..0x206]
        .copy_from_slice(&[0xff, 0x15, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);

    bytes[0x1e0..0x1e3].copy_from_slice(&[0x55, 0x8b, 0xec]);

    bytes[0x1f0..0x1f5].copy_from_slice(&[0x3d, 0x5c, 0x6e, 0x00, 0x00]);

    bytes[0x300..0x306]
        .copy_from_slice(&[0xff, 0x15, slot_le[0], slot_le[1], slot_le[2], slot_le[3]]);
    bytes[0x2e0..0x2e3].copy_from_slice(&[0x55, 0x8b, 0xec]);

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
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::EMBED_ABLE));
            assert!(param.flags.contains(HookType::EMBED_DYNA_SJIS));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(param.flags.contains(HookType::EMBED_AFTER_NEW));
            assert_eq!(
                candidates[0].config.embed_hook_font(),
                crate::embed::HookFontType::F_TEXTOUT_A
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_is_no_match_without_export_or_gate() {
    let adapter = AzuriteAdapter;
    let range = ScanRange::new(0x10000, vec![0x41; 0x400], true).unwrap();
    let scan = &ScanEvidence::new(Architecture::X86, vec![range]);

    assert!(matches!(
        adapter.discover_with_export(scan, None),
        DiscoveryResult::NoMatch
    ));

    assert!(matches!(
        adapter.discover_with_export(scan, Some(0x7000_0000)),
        DiscoveryResult::NoMatch
    ));
}
