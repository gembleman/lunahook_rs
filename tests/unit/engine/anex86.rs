use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_case_insensitive_anex86_exe() {
    let adapter = Anex86Adapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["ANEX86.EXE"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&miss), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn scan_process_name_matches_basename_and_keeps_file_fallback() {
    let adapter = Anex86Adapter;
    let code = ScanRange::new(0x400000, [0x90], true).unwrap();
    let process = ScanEvidence::new(Architecture::X86, [code.clone()])
        .with_process_name(r"C:\sample\AnEx86.EXE");
    assert_eq!(
        adapter.detect_with_scan(&process),
        Some(DetectionResult::Match)
    );

    let directory_only = ScanEvidence::new(Architecture::X86, [code.clone()])
        .with_process_name(r"C:\anex86\game.exe");
    assert_eq!(adapter.detect_with_scan(&directory_only), None);

    let no_process =
        ScanEvidence::new(Architecture::X86, [code]).with_process_name(r"C:\sample\other.exe");
    assert_eq!(adapter.detect_with_scan(&no_process), None);
    let file = DetectionEvidence::new(Architecture::X86, ["anex86.exe"]);
    assert_eq!(adapter.detect(&file), DetectionResult::Match);
}

#[test]
fn discover_hooks_every_match_with_prefix_backup() {
    let adapter = Anex86Adapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x0..0x2].copy_from_slice(&[0x31, 0x41]);
    bytes[0x2..0x8].copy_from_slice(&[0x8a, 0x11, 0x0c, 0x8a, 0x11, 0x0d]);

    bytes[0x2a0..0x2a6].copy_from_slice(&[0x8a, 0x52, 0x0c, 0x8a, 0x52, 0x0d]);

    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);

            assert_eq!(candidates[0].address, 0x10000);

            assert_eq!(candidates[1].address, 0x102a0);
            let param = candidates[1]
                .config
                .hook_param(candidates[1].address)
                .unwrap();
            assert_eq!(param.offset, -12);
            assert!(param.flags.contains(HookType::USING_CHAR));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn encode_skips_when_gate_flag_set() {
    assert_eq!(anex86_encode(1, 0x50, 0x01), None);
}

#[test]
fn encode_emits_single_byte_when_high_byte_zero() {
    assert_eq!(anex86_encode(0, 0x40, 0x00), Some(vec![0x01]));
}

#[test]
fn encode_even_high_byte_adds_0x7e() {
    assert_eq!(anex86_encode(0, 0x40, 0x02), Some(vec![0x81, 0xbe]));
}

#[test]
fn encode_odd_high_byte_uses_jis_table_l() {
    assert_eq!(anex86_encode(0, 0x50, 0x41), Some(vec![0xe1, 0x6f]));

    assert_eq!(anex86_encode(0, 0x46, 0x33), Some(vec![0x9a, 0x65]));
}

#[test]
fn encode_rejects_out_of_range_trail_bytes() {
    assert_eq!(anex86_encode(0, 0x80, 0x02), None);
    assert_eq!(anex86_encode(0, 0x40, 0x80), None);
}
