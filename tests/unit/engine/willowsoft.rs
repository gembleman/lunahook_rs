use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_selene_dll() {
    let adapter = WillowSoftAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Selene.dll"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
    let wrong_arch = DetectionEvidence::new(Architecture::X64, vec!["Selene.dll"]);
    if let DetectionResult::Unsupported { required, .. } = adapter.detect(&wrong_arch) {
        assert_eq!(required, Architecture::X86);
    } else {
        panic!("expected Unsupported for x64");
    }
}

#[test]
fn discover_resolves_enclosing_stack2_full_string() {
    let adapter = WillowSoftAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[0].config.name, "WillowSoft");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 8);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::FULL_STRING));
            assert!(param.text_fun.is_some());
            assert!(param.filter_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_drops_ascii_repeats_and_line_markers() {
    let mut buffer = FilterBuffer::from_bytes(b"[name]\x81\x40\n\x81\x40");
    willowsoft_filter(&mut buffer, &HookParam::default());

    assert_eq!(buffer.as_bytes(), b"[name]");

    let mut buffer = FilterBuffer::from_bytes(b"\x93\xfa\x96\x7b\x81\x40\n\x81\x40");
    willowsoft_filter(&mut buffer, &HookParam::default());

    assert_eq!(buffer.as_bytes(), b"\x93\xfa\x96\x7b");

    let mut second = FilterBuffer::from_bytes(b"\x93\xfa\x96\x7b\x81\x40\n\x81\x40");
    willowsoft_filter(&mut second, &HookParam::default());
    assert!(second.is_empty());
}
