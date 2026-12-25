use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_four_gate_files() {
    let adapter = BroccoliAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["voice1.pak", "voice.pak", "data.pak", "data1.pak"]
        )),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["voice.pak"]
        )),
        DetectionResult::NoMatch
    );
}

#[test]
fn probe_gates_the_signature_scan() {
    let adapter = BroccoliAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(0x10000, bytes.clone(), true).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );

    bytes[0x40..0x40 + PROBE.len()].copy_from_slice(PROBE.as_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x200 + HOOK_OFFSET);
            assert_eq!(candidates[0].config.name, "Broccoli");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -12);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_drops_lone_backslash() {
    let mut buffer = FilterBuffer::from_bytes(b"\\");
    broccoli_filter(&mut buffer, &HookParam::default());
    assert!(buffer.is_empty());
    let mut kept = FilterBuffer::from_bytes(b"\\n");
    broccoli_filter(&mut kept, &HookParam::default());
    assert_eq!(kept.as_bytes(), b"\\n");
}
