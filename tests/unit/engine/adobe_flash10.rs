use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_is_documented_no_match_for_the_resource_string_probe() {
    let adapter = AdobeFlash10Adapter;
    let input = DetectionEvidence::new(Architecture::X86, [] as [&str; 0]);
    assert_eq!(adapter.detect(&input), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_finds_flash10_hook_with_ascii_garbage_filter() {
    let adapter = AdobeFlash10Adapter;
    let mut bytes = vec![0x41; 0x200];
    let sig = crate::discovery::BytePattern::must_parse(FLASH10_SIG);
    let off = 0x100;
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[off + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10100);
            assert_eq!(candidates[0].config.name, "Adobe Flash 10");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::CODEC_UTF16));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_returns_both_strategies_in_install_order() {
    let adapter = AdobeFlash10Adapter;
    let mut bytes = vec![0x41; 0x400];
    let sig10 = crate::discovery::BytePattern::must_parse(FLASH10_SIG);
    for (i, b) in sig10.bytes().iter().enumerate() {
        bytes[0x100 + i] = *b;
    }
    let sig11 = crate::discovery::BytePattern::must_parse(FLASH11_SIG);
    for (i, b) in sig11.bytes().iter().enumerate() {
        bytes[0x300 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].address, 0x10100);
            assert_eq!(candidates[0].config.name, "Adobe Flash 10");
            assert_eq!(candidates[1].address, 0x10300);
            assert_eq!(candidates[1].config.name, "Adobe Flash 11");
            let p11 = candidates[1]
                .config
                .hook_param(candidates[1].address)
                .unwrap();
            assert_eq!(p11.offset, 16);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_is_no_match_without_either_signature() {
    let adapter = AdobeFlash10Adapter;
    let range = ScanRange::new(0x10000, vec![0x41; 0x200], true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}

#[test]
fn filter_drops_pure_ascii_and_keeps_wide_text() {
    let hp = HookParam::default();

    let mut ascii =
        FilterBuffer::from_utf16(&"Dat/Chr/HAL_061.swf".encode_utf16().collect::<Vec<u16>>());
    adobe_flash_filter(&mut ascii, &hp);
    assert!(ascii.as_bytes().is_empty());

    let mut wide = FilterBuffer::from_utf16(&"漢字テキスト".encode_utf16().collect::<Vec<u16>>());
    adobe_flash_filter(&mut wide, &hp);
    assert!(!wide.as_bytes().is_empty());
}
