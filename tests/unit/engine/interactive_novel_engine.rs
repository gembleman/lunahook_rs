use super::*;
use crate::engine::{ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn scan_detect_requires_module_and_main_resource() {
    let adapter = InteractiveNovelEngineAdapter;
    let mut bytes = vec![0u8; 128];
    let mut resource = Vec::new();
    for unit in "Interactive Novel Engine".encode_utf16() {
        resource.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&resource);
    let main = ScanRange::new(0x1000, bytes, false).unwrap();
    let module = ScanRange::new(0x3000, [0x90], true)
        .unwrap()
        .with_module("mscorwks.dll");
    let input = ScanEvidence::new(Architecture::X86, [module])
        .with_readable_main_ranges([main])
        .with_loaded_modules(["mscorwks.dll"]);
    assert_eq!(
        EngineAdapter::detect_with_scan(&adapter, &input),
        Some(DetectionResult::Match)
    );
}

#[test]
fn signature_yields_in_place_candidate_on_edx() {
    let base = 0x1000_0000usize;
    let mut bytes = vec![0x90u8; 0x2000];
    let sig = crate::discovery::BytePattern::must_parse(SIG);
    let raw = sig.bytes();
    bytes[0x400..0x400 + raw.len()].copy_from_slice(raw);
    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    let res = InteractiveNovelEngineAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x400);
    assert_eq!(candidates[0].config.name, "InteractiveNovelEngine");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::CODEC_UTF8));
    assert!(hp.flags.contains(HookType::FULL_STRING));
}

#[test]
fn filter_drops_ascii_dedups_and_strips_metadata() {
    let mut buf = FilterBuffer::from_bytes(b"hello");
    interactive_novel_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"");

    let mut buf = FilterBuffer::from_bytes("あいうowner = abc@x".as_bytes());
    interactive_novel_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), "あいう".as_bytes());

    let mut buf = FilterBuffer::from_bytes("あいうowner = abc@x".as_bytes());
    interactive_novel_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"");
}
