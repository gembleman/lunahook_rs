use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_splits_tac_and_g2() {
    let tanuki = TanukiAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["game.tac"]);
    assert_eq!(tanuki.detect(&input), DetectionResult::Match);
    assert_eq!(
        tanuki.detect(&DetectionEvidence::new(Architecture::X86, vec!["game.g2"])),
        DetectionResult::NoMatch
    );

    let last = TanukiLastAdapter;
    assert_eq!(
        last.detect(&DetectionEvidence::new(Architecture::X86, vec!["game.g2"])),
        DetectionResult::Match
    );
    assert_eq!(
        last.detect(&DetectionEvidence::new(Architecture::X86, vec!["game.tac"])),
        DetectionResult::NoMatch
    );
}

#[test]
fn value_scan_hooks_enclosing_tanuki_soft() {
    let adapter = TanukiAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x14c..0x150].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    bytes[0x150..0x154].copy_from_slice(&[0x40, 0x81, 0x00, 0x00]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x150);
            assert_eq!(candidates[0].config.name, "TanukiSoft");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::EMBED_ABLE));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert_eq!(
                candidates[0].config.embed_hook_font(),
                crate::embed::HookFontType::F_GET_GLYPH_OUTLINE_A
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn hook2_falls_through_to_tanuki_stack2() {
    let adapter = TanukiAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(HOOK2_SIG)
        .bytes()
        .to_vec();
    bytes[0x120..0x120 + sig.len()].copy_from_slice(&sig);
    bytes[0x11c..0x120].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x120);
            assert_eq!(candidates[0].config.name, "Tanuki");
            assert_eq!(
                candidates[0]
                    .config
                    .hook_param(candidates[0].address)
                    .unwrap()
                    .offset,
                8
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn hook3_filter_replaces_sjis_pair() {
    let mut buffer = FilterBuffer::from_bytes(&[0x30, 0x98, 0x87, 0x31]);
    tanuki3_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), &[0x30, 0x81, 0x5c, 0x81, 0x5c, 0x31]);
}

#[test]
fn tanuki_last_scans_value_only() {
    let adapter = TanukiLastAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(HOOK3_SIG)
        .bytes()
        .to_vec();
    bytes[0x120..0x120 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );
}
