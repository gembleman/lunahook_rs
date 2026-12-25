use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_live_dll() {
    let adapter = LiveAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["live.dll"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["live.dl"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn insert_live_hook_alone_when_no_switch() {
    let adapter = LiveAdapter;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x100..0x107].copy_from_slice(&[0x64, 0x89, 0x20, 0x8B, 0x45, 0x0C, 0x50]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[0].config.name, "Live");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -16);
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn live2_derefs_jumptable_and_hooks_after_prologue() {
    let adapter = LiveAdapter;
    let mut bytes = vec![0x41; 0x800];

    let sig = crate::discovery::BytePattern::must_parse(LIVE2_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let jmptable = 0x10000 + 0x400u64;
    let disp = jmptable as u32;
    bytes[0x100 + sig.len() - 4..0x100 + sig.len()].copy_from_slice(&disp.to_le_bytes());

    let entry_off = 0x400 + JUMP_INDEX * 4;
    bytes[entry_off..entry_off + 4].copy_from_slice(&(0x10000u32 + 0x500).to_le_bytes());

    let checkok = crate::discovery::BytePattern::must_parse(CHECKOK)
        .bytes()
        .to_vec();
    bytes[0x500..0x500 + checkok.len()].copy_from_slice(&checkok);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert!(candidates.iter().any(|c| c.config.name == "Live2"));
            let live2 = candidates
                .iter()
                .find(|c| c.config.name == "Live2")
                .unwrap();
            assert_eq!(live2.address, 0x10000 + 0x500 + checkok.len());
            let param = live2.config.hook_param(live2.address).unwrap();
            assert_eq!(param.offset, -16);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(param.filter_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_trims_and_drops_seen_prefix() {
    let mut buffer = FilterBuffer::from_bytes(b"  hello  ");
    live_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"hello");
}

#[test]
fn trim_whitespace_strips_the_c_locale_set_including_vertical_tab() {
    assert_eq!(trim_whitespace(b"\t\n\x0b\x0c\r hi \t\n\x0b\x0c\r"), b"hi");
    assert_eq!(trim_whitespace(b""), b"");
    assert_eq!(trim_whitespace(b"   "), b"");
}
