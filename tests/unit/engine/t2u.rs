use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_four_gate_files() {
    let adapter = T2UAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["a.zbm", "scene00.bdt", "b.dat", "c.Snn"]
        )),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["a.zbm"])),
        DetectionResult::NoMatch
    );
}

#[test]
fn export_form_hooks_the_resolved_address() {
    let adapter = T2UAdapter;
    let range = ScanRange::new(0x10000, vec![0xcc; 0x10], true).unwrap();
    let out = adapter.discover_with_export(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        Some(0x1234_5678),
    );
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x1234_5678);
            assert_eq!(candidates[0].config.name, "T2U");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 16);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_drops_only_repeated_lines() {
    let mut first = FilterBuffer::from_bytes(b"hello");
    t2u_filter(&mut first, &HookParam::default());
    assert_eq!(first.as_bytes(), b"hello");

    let mut second = FilterBuffer::from_bytes(b"hello");
    t2u_filter(&mut second, &HookParam::default());
    assert!(second.is_empty());

    let mut third = FilterBuffer::from_bytes(b"world");
    t2u_filter(&mut third, &HookParam::default());
    assert_eq!(third.as_bytes(), b"world");
}
