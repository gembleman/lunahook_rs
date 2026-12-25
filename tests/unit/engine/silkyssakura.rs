use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_pak_data001() {
    let adapter = SilkyssakuraAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["pak/data001.pak"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["data001.pak"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn caller_of_glyph_w_is_the_hook() {
    let adapter = SilkyssakuraAdapter;

    let mut bytes = vec![0x41; 0x4000];
    let slot_addr = 0x10000usize + 0x1300;
    let target = 0x7f00_5566usize;

    bytes[0x1100] = 0xff;
    bytes[0x1101] = 0x15;
    bytes[0x1102..0x1106].copy_from_slice(&(slot_addr as u32).to_le_bytes());
    let slot = slot_addr - 0x10000;
    bytes[slot..slot + 4].copy_from_slice(&(target as u32).to_le_bytes());

    bytes[0x1060..0x1062].copy_from_slice(&[0xcc, 0xcc]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        Some(target),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].config.name, "Silkyssakura");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 12);
            assert_eq!(param.split, 20);
            assert!(param.flags.contains(HookType::DATA_INDIRECT));
            assert!(param.flags.contains(HookType::USING_CHAR));
            assert!(param.flags.contains(HookType::USING_SPLIT));
            assert!(param.flags.contains(HookType::CODEC_UTF16));
        }
        other => panic!("expected Found, got {other:?}"),
    }
    assert_eq!(
        adapter.discover_with_export(&ScanEvidence::new(Architecture::X86, vec![]), None),
        DiscoveryResult::NoMatch
    );
}
