use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_four_gate_files() {
    let adapter = AntiqueAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["a.VMC", "vorbis.acm", "SE.DAT", "PACK.DAT"]
        )),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["a.VMC"])),
        DetectionResult::NoMatch
    );
}

#[test]
fn signature_hooks_enclosing_function_with_split_and_direct() {
    let adapter = AntiqueAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);
    bytes[0x1b8..0x1c0].fill(0xcc);
    bytes[0x1c0] = 0x55;
    bytes[0x1c1] = 0x8b;
    bytes[0x1c2] = 0xec;
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x1c0);
            assert_eq!(candidates[0].config.name, "antique");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 4);
            assert_eq!(param.index, 0);
            assert_eq!(param.split, 12);
            assert_eq!(param.split_index, 0);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::DATA_INDIRECT));
            assert!(param.flags.contains(HookType::USING_SPLIT));
            assert!(param.flags.contains(HookType::SPLIT_INDIRECT));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_alternates_and_removes_backslash_n() {
    let mut buffer = FilterBuffer::from_bytes(b"ok\\n");
    antique_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"ok");
    let mut second = FilterBuffer::from_bytes(b"dropme");
    antique_filter(&mut second, &HookParam::default());
    assert!(second.is_empty());

    let mut third = FilterBuffer::from_bytes(b"\\n");
    antique_filter(&mut third, &HookParam::default());
    assert!(third.is_empty());
}
