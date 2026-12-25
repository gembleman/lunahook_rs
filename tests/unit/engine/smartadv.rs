use super::*;
use crate::engine::{ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn scan_detect_requires_modules_and_smartadv_resource() {
    let adapter = SmartadvAdapter;
    let mut bytes = Vec::new();
    for unit in "Scenario Script Engine".encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let resource = ScanRange::new(0x1000, bytes, false)
        .unwrap()
        .with_module("smartadv.dll");
    let input = ScanEvidence::new(Architecture::X86, [resource]).with_loaded_modules([
        "smartadv.dll",
        "video.dll",
        "NSL.dll",
    ]);
    assert_eq!(adapter.detect_with_scan(&input), DetectionResult::Match);
}

#[test]
fn iat_dispatch_resolves_to_enclosing_function() {
    let video_base = 0x1000_0000usize;

    let create_font = 0x7730_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(video_base - 0x1000, create_font);
    let header_range = header_range.with_module_base(VIDEO_MODULE, video_base - 0x1000);
    let mut bytes = vec![0x90u8; 0x2000];

    let call_at = 0x808usize;
    bytes[call_at] = 0xff;
    bytes[call_at + 1] = 0x15;
    bytes[call_at + 2..call_at + 6].copy_from_slice(&(slot as u32).to_le_bytes());

    bytes[0x7fc..0x800].copy_from_slice(&[0xcc; 4]);

    let range = executable(bytes, video_base);
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = SmartadvAdapter.discover_full(&input, Some(create_font));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, video_base + 0x800);
    assert_eq!(candidates[0].config.name, "SmartAdv");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
}

#[test]
fn missing_export_fails_closed() {
    let base = 0x1000_0000usize;
    let bytes = vec![0x90u8; 0x100];
    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    assert_eq!(
        SmartadvAdapter.discover_full(&input, None),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn filter_removes_newlines() {
    let mut buf = FilterBuffer::from_bytes(b"a\nb");
    smartadv_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"ab");
}
