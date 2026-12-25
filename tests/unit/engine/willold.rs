use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

const TEXTOUT: usize = 0x7f00_5566;

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_all_three_bin_env_wbp_files() {
    let adapter = WilloldAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["x.BIN", "DATA/a.ENV", "DATA/b.WBP"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["x.BIN", "DATA/a.ENV"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    let wrong =
        DetectionEvidence::new(Architecture::X64, vec!["x.BIN", "DATA/a.ENV", "DATA/b.WBP"]);
    if let DetectionResult::Unsupported { required, .. } = adapter.detect(&wrong) {
        assert_eq!(required, Architecture::X86);
    } else {
        panic!("expected Unsupported on x64");
    }
}

#[test]
fn no_export_is_no_match() {
    let adapter = WilloldAdapter;
    let scan = ScanEvidence::new(Architecture::X86, vec![]);
    assert_eq!(
        adapter.discover_with_export(&scan, None),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn longjump_nearcall_funcstart_chain_resolves_stack1() {
    let base = 0x0040_0000usize;

    let mut bytes = vec![0x41; 0x3000];

    bytes[0xe00] = 0x55;
    bytes[0xe01] = 0x8b;
    bytes[0xe02] = 0xec;

    let jump_site = base + 0x300;
    bytes[0x1000] = 0xe8;
    let rel = (jump_site as u32).wrapping_sub((base + 0x1000 + 5) as u32);
    bytes[0x1001..0x1005].copy_from_slice(&rel.to_le_bytes());

    bytes[0x300] = 0xff;
    bytes[0x301] = 0x25;
    let slot = base + 0x2000;
    bytes[0x302..0x306].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[0x2000..0x2004].copy_from_slice(&(TEXTOUT as u32).to_le_bytes());

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = WilloldAdapter.discover_with_export(&input, Some(TEXTOUT));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0xe00);
    assert_eq!(candidates[0].config.name, "Willold");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
}

#[test]
fn missing_long_jump_dispatch_is_no_match() {
    let base = 0x0040_0000usize;
    let bytes = vec![0x41; 0x1000];
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = WilloldAdapter.discover_with_export(&input, Some(TEXTOUT));
    assert_eq!(res, DiscoveryResult::NoMatch);
}
