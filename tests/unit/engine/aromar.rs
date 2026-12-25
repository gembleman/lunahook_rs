use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_eight_files() {
    let adapter = AromarieAdapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "scene.db",
            "script.axr",
            "se.axr",
            "system.db",
            "user.db",
            "koe.axr",
            "cg.axr",
            "bgm.axr",
        ],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(
        Architecture::X86,
        vec!["scene.db", "script.axr", "se.axr", "system.db"],
    );
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

fn range_with_chain() -> ScanRange {
    let mut bytes = vec![0x41; 0x1200];

    bytes[0xdc..0xe0].copy_from_slice(&[0xcc; 4]);

    bytes[0x20..0x20 + SQL_PROBE.len()].copy_from_slice(SQL_PROBE.as_bytes());
    bytes[0x100] = 0x68;
    let sql_addr = (0x10000 + 0x20) as u32;
    bytes[0x101..0x105].copy_from_slice(&sql_addr.to_le_bytes());

    bytes[0x200] = 0xe8;
    let end = 0x10000 + 0x205;
    bytes[0x201..0x205].copy_from_slice(&((0x100E0usize).wrapping_sub(end) as i32).to_le_bytes());
    bytes[0x300] = 0xe8;
    let end2 = 0x10000 + 0x305;
    bytes[0x301..0x305].copy_from_slice(&((0x100E0usize).wrapping_sub(end2) as i32).to_le_bytes());

    bytes[0x1dc..0x1e0].copy_from_slice(&[0xcc; 4]);

    bytes[0x5dc..0x5e0].copy_from_slice(&[0xcc; 4]);
    let tsig = crate::discovery::BytePattern::must_parse(TEXT_SIG)
        .bytes()
        .to_vec();
    bytes[0x600..0x600 + tsig.len()].copy_from_slice(&tsig);

    bytes[0x700] = 0xe8;
    let end3 = 0x10000 + 0x705;
    bytes[0x701..0x705].copy_from_slice(&((0x105E0usize).wrapping_sub(end3) as i32).to_le_bytes());
    bytes[0x800] = 0xe8;
    let end4 = 0x10000 + 0x805;
    bytes[0x801..0x805].copy_from_slice(&((0x105E0usize).wrapping_sub(end4) as i32).to_le_bytes());

    bytes[0x6dc..0x6e0].copy_from_slice(&[0xcc; 4]);

    ScanRange::new(0x10000, bytes, true).unwrap()
}

#[test]
fn discover_returns_name_then_text_hooks() {
    let adapter = AromarieAdapter;
    let range = range_with_chain();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].address, 0x101E0);
            assert_eq!(candidates[0].config.name, "AromarieName");
            let name_param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(name_param.offset, 4);
            assert!(name_param.flags.contains(HookType::USING_STRING));
            assert!(name_param.flags.contains(HookType::EMBED_ABLE));
            assert!(name_param.flags.contains(HookType::EMBED_AFTER_OVERWRITE));
            assert!(name_param.flags.contains(HookType::EMBED_DYNA_SJIS));
            assert!(name_param.flags.contains(HookType::NO_CONTEXT));

            assert_eq!(candidates[1].address, 0x106E0);
            assert_eq!(candidates[1].config.name, "AromarieText");
            let text_param = candidates[1]
                .config
                .hook_param(candidates[1].address)
                .unwrap();
            assert!(text_param.flags.contains(HookType::EMBED_AFTER_NEW));
            assert!(text_param.filter_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_without_text_signature_returns_name_only() {
    let adapter = AromarieAdapter;
    let mut range = range_with_chain();

    std::sync::Arc::make_mut(&mut range.bytes)[0x600..0x620].fill(0x41);
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].config.name, "AromarieName");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_drops_backslash_word_and_percent_groups() {
    let mut buffer = FilterBuffer::from_bytes(b"a\\b%qq%c");
    aromar_filter(&mut buffer, &HookParam::default());

    assert_eq!(buffer.as_bytes(), b"ac");

    let mut kept = FilterBuffer::from_bytes(b"plain");
    aromar_filter(&mut kept, &HookParam::default());
    assert_eq!(kept.as_bytes(), b"plain");
}
