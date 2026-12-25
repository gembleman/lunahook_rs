use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_five_wdt_sdt_gdt_globs() {
    let adapter = PinpaiAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "bgm/a.wdt",
            "eve/a.sdt",
            "gra/a.gdt",
            "se/a.wdt",
            "voice/a.wdt",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(
        Architecture::X86,
        vec!["bgm/a.wdt", "eve/a.sdt", "gra/a.gdt", "se/a.wdt"],
    );
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn discover_hooks_the_match_in_place_with_data_indirect() {
    let adapter = PinpaiAdapter;
    let mut bytes = vec![0x41; 0x200];
    bytes[0x80..0xa3].copy_from_slice(&[
        0x83, 0xEC, 0x14, 0x53, 0x56, 0x57, 0x8B, 0x7C, 0x24, 0x10, 0x8B, 0xF1, 0x8A, 0x17, 0x80,
        0xFA, 0x81, 0x75, 0x05, 0x80, 0x7F, 0x01, 0x40, 0x75, 0x03, 0x8B, 0x86, 0x00, 0x01, 0x00,
        0x00, 0x5F, 0x83, 0xC0, 0x18,
    ]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10080);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 8);
            assert!(param.flags.contains(HookType::USING_CHAR));
            assert!(param.flags.contains(HookType::DATA_INDIRECT));
            assert!(!param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_clears_ru_and_ro_markers_only() {
    let hp = HookParam::default();
    let mut ru = FilterBuffer::from_bytes(b"\x83\xcb");
    pinpai_filter(&mut ru, &hp);
    assert!(ru.as_bytes().is_empty());
    let mut ro = FilterBuffer::from_bytes(b"\x83\xca");
    pinpai_filter(&mut ro, &hp);
    assert!(ro.as_bytes().is_empty());
    let mut other = FilterBuffer::from_bytes(b"text");
    pinpai_filter(&mut other, &hp);
    assert_eq!(other.as_bytes(), b"text");
}
