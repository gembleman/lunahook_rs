use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_all_three_dat() {
    let a = RejetAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["gd.dat", "pf.dat", "sd.dat"]);
    assert_eq!(a.detect(&ok), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["gd.dat", "pf.dat"]);
    assert_eq!(a.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn type2_short_circuits_over_type1() {
    let base = 0x0040_0000usize;
    let sig2: Vec<u8> = [
        0xff, 0xf0, 0x0f, 0xc1, 0x11, 0x4a, 0x85, 0xd2, 0x7f, 0x0a, 0x8b, 0x08, 0x8b, 0x11, 0x50,
        0x8b, 0x42, 0x04, 0xff, 0xd0, 0x8b, 0x4c, 0x24, 0x14,
    ]
    .to_vec();
    let mut bytes = vec![0x41; 0x1000];
    bytes[0x100..0x100 + sig2.len()].copy_from_slice(&sig2);

    let addr = base + 0x100 + OFFSET_TYPE2;
    bytes[addr - base - 3..addr - base + 1].copy_from_slice(&GUARD_DWORD.to_le_bytes());
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_rejet(&input);
    let c = res.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].address, addr);
    let hp = c[0].config.hook_param(c[0].address).unwrap();
    assert_eq!(hp.offset, HOOK_OFF_TYPE2);
    assert!(hp.flags.contains(HookType::FIXING_SPLIT));
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
    assert!(!hp.flags.contains(HookType::USING_STRING));
}

#[test]
fn type1_resolves_negative_base_offset() {
    let base = 0x0040_0000usize;
    let sig1: Vec<u8> = [0xff, 0xf0, 0x0f, 0xc1, 0x11, 0x4a, 0x85, 0xd2, 0x0f, 0x8f].to_vec();
    let mut bytes = vec![0x41; 0x1000];
    bytes[0x300..0x300 + sig1.len()].copy_from_slice(&sig1);
    let addr = base + 0x300 + OFFSET_TYPE1;
    bytes[addr - base - 3..addr - base + 1].copy_from_slice(&GUARD_DWORD.to_le_bytes());
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_rejet(&input);
    let c = res.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].address, addr);
    let hp = c[0].config.hook_param(c[0].address).unwrap();
    assert_eq!(hp.offset, HOOK_OFF_TYPE1);
}

#[test]
fn type3_finds_push_immediate_after_type2_signature() {
    let base = 0x0040_0000usize;
    let sig2: Vec<u8> = [
        0xff, 0xf0, 0x0f, 0xc1, 0x11, 0x4a, 0x85, 0xd2, 0x7f, 0x0a, 0x8b, 0x08, 0x8b, 0x11, 0x50,
        0x8b, 0x42, 0x04, 0xff, 0xd0, 0x8b, 0x4c, 0x24, 0x14,
    ]
    .to_vec();
    let sig_start = 0x100usize;
    let mut bytes = vec![0x41; 0x1000];
    bytes[sig_start..sig_start + sig2.len()].copy_from_slice(&sig2);

    let hook_rel = sig_start + sig2.len() + TYPE3_SCAN_START;
    bytes[hook_rel - 1] = 0x52;
    bytes[hook_rel] = 0x68;
    bytes[hook_rel + 5] = 0xe8;

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_rejet(&input);
    let c = res.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].address, base + hook_rel);
    let hp = c[0].config.hook_param(c[0].address).unwrap();
    assert_eq!(hp.offset, HOOK_OFF_TYPE2);
    assert!(hp.flags.contains(HookType::FIXING_SPLIT));
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
}

#[test]
fn type3_rejects_incomplete_following_window_without_panicking() {
    let base = 0x0040_0000usize;
    let sig2: Vec<u8> = [
        0xff, 0xf0, 0x0f, 0xc1, 0x11, 0x4a, 0x85, 0xd2, 0x7f, 0x0a, 0x8b, 0x08, 0x8b, 0x11, 0x50,
        0x8b, 0x42, 0x04, 0xff, 0xd0, 0x8b, 0x4c, 0x24, 0x14,
    ]
    .to_vec();
    let mut bytes = vec![0x41; sig2.len() + TYPE3_SCAN_START + 2];
    bytes[..sig2.len()].copy_from_slice(&sig2);
    let hook_rel = sig2.len() + TYPE3_SCAN_START;
    bytes[hook_rel - 1] = 0x52;
    bytes[hook_rel] = 0x68;

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(insert_rejet(&input), DiscoveryResult::NoMatch);
}

#[test]
fn is_tokyo_follows_original_short_circuit_order() {
    let a = RejetAdapter;

    let files_only = DetectionEvidence::new(Architecture::X86, vec!["gd.dat", "pf.dat", "sd.dat"]);
    assert!(!is_tokyo(&files_only));
    assert_eq!(a.detect(&files_only), DetectionResult::Match);

    let resource_only = DetectionEvidence::new(Architecture::X86, Vec::<&str>::new())
        .with_resource_strings(["Rejet株式会社"]);
    assert!(is_tokyo(&resource_only));
    assert_eq!(a.detect(&resource_only), DetectionResult::Match);

    let both = DetectionEvidence::new(Architecture::X86, vec!["gd.dat", "pf.dat", "sd.dat"])
        .with_resource_strings(["Rejet株式会社"]);
    assert!(!is_tokyo(&both));
    assert_eq!(a.detect(&both), DetectionResult::Match);

    let neither = DetectionEvidence::new(Architecture::X86, Vec::<&str>::new());
    assert!(!is_tokyo(&neither));
    assert_eq!(a.detect(&neither), DetectionResult::NoMatch);
}

#[test]
fn tokyo_filter_strips_the_full_width_space() {
    let mut buffer = crate::filters::FilterBuffer::from_bytes(b"a\x81\x40b");
    rejet_tokyo_filter(&mut buffer, &crate::params::HookParam::default());
    assert_eq!(buffer.as_bytes(), b"ab");
}

#[test]
fn discover_tokyo_without_export_is_no_match() {
    let base = 0x0040_0000usize;
    let range = executable(vec![0x41; 0x1000], base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        insert_rejet_tokyo_hook(&input, None),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_tokyo_without_dispatch_pattern_is_no_match() {
    let base = 0x0040_0000usize;
    let range = executable(vec![0x41; 0x1000], base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        insert_rejet_tokyo_hook(&input, Some(0x0045_2000)),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_tokyo_picks_last_dispatch_like_original_reverse_search() {
    let base = 0x0040_0000usize;
    let glyph = 0x0045_2000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let slot_bytes = (slot as u32).to_le_bytes();
    let mut bytes = vec![0x41; 0x2000];

    bytes[0x21c..0x220].copy_from_slice(&[0xcc; 4]);
    bytes[0x220] = 0xff;
    bytes[0x221] = 0x15;
    bytes[0x222..0x226].copy_from_slice(&slot_bytes);

    bytes[0x41c..0x420].copy_from_slice(&[0xcc; 4]);
    bytes[0x420] = 0xff;
    bytes[0x421] = 0x15;
    bytes[0x422..0x426].copy_from_slice(&slot_bytes);

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = insert_rejet_tokyo_hook(&input, Some(glyph));
    let c = res.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].address, base + 0x420);

    let hp = c[0].config.hook_param(c[0].address).unwrap();
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
    assert!(hp.flags.contains(HookType::USING_SPLIT));
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
    assert_eq!(hp.split, Register::Edi.reg_offset());
    assert!(hp.filter_fun.is_some());
}

#[test]
fn missing_guard_keeps_searching_then_none() {
    let base = 0x0040_0000usize;
    let sig2: Vec<u8> = [
        0xff, 0xf0, 0x0f, 0xc1, 0x11, 0x4a, 0x85, 0xd2, 0x7f, 0x0a, 0x8b, 0x08, 0x8b, 0x11, 0x50,
        0x8b, 0x42, 0x04, 0xff, 0xd0, 0x8b, 0x4c, 0x24, 0x14,
    ]
    .to_vec();
    let mut bytes = vec![0x41; 0x1000];
    bytes[0x100..0x100 + sig2.len()].copy_from_slice(&sig2);

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(insert_rejet(&input), DiscoveryResult::NoMatch);
}
