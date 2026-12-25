use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_ykc_file() {
    let a = YukaSystem2Adapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["game.ykc"]);
    assert_eq!(a.detect(&ok), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X86, vec!["game.dat"]);
    assert_eq!(a.detect(&miss), DetectionResult::NoMatch);
    let x64 = DetectionEvidence::new(Architecture::X64, vec!["game.ykc"]);
    if let DetectionResult::Unsupported { required, .. } = a.detect(&x64) {
        assert_eq!(required, Architecture::X86);
    } else {
        panic!("expected Unsupported");
    }
}

#[test]
fn yuka_system2_hooks_prologue_in_place_utf8_split() {
    let base = 0x0040_0000usize;
    let sig = [
        0x55, 0x8b, 0xec, 0x8b, 0x45, 0x08, 0x8b, 0x4d, 0x0c, 0x8a, 0x11, 0x88, 0x10, 0x5d, 0xc3,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x30..0x30 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_yuka_system2(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x30);
    assert_eq!(candidates[0].config.name, "YukaSystem2");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert_eq!(hp.split, 8);
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::CODEC_UTF8));
}

#[test]
fn yuka_system2_hook2_enclosing_data_indirect() {
    let base = 0x0040_0000usize;
    let sig = [
        0x0f, 0xb6, 0x07, 0x83, 0xe8, 0x40, 0x75, 0x03, 0x0f, 0xb6, 0x47, 0x01, 0x83, 0xe8, 0x67,
        0x8d, 0x4f, 0x01, 0x75, 0x02, 0x0f, 0xb6, 0x41, 0x01, 0x83, 0xc1, 0x01, 0x83, 0xe8, 0x66,
        0x74, 0x04,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x50..0x50 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_yuka_system2_hook2(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x50);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
    assert_eq!(hp.split, 4);
    assert_eq!(hp.index, 0);
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
}

fn h1_signature(slot: u32) -> Vec<u8> {
    let mut sig = Vec::with_capacity(66);
    sig.extend_from_slice(&[0xff, 0x15]);
    sig.extend_from_slice(&slot.to_le_bytes());
    sig.extend_from_slice(&[0x83, 0xf8, 0x01, 0x0f, 0x85]);
    sig.extend_from_slice(&[0xaa; 4]);
    sig.extend_from_slice(&[0x33, 0xd2, 0xb9, 0x02, 0x00, 0x00, 0x00, 0xbf]);
    sig.extend_from_slice(&[0xbb; 4]);
    sig.extend_from_slice(&[0x8b, 0xf3, 0x33, 0xc0, 0xf3, 0xa6, 0x74]);
    sig.push(0xcc);
    sig.push(0xb8);
    sig.extend_from_slice(&[0xdd; 4]);
    sig.extend_from_slice(&[
        0x8a, 0x48, 0x02, 0x83, 0xc0, 0x02, 0x83, 0xc2, 0x02, 0x84, 0xc9, 0x74,
    ]);
    sig.push(0xee);
    sig.extend_from_slice(&[
        0xb9, 0x02, 0x00, 0x00, 0x00, 0x8b, 0xf8, 0x8b, 0xf3, 0x33, 0xed, 0xf3, 0xa6,
    ]);
    assert_eq!(sig.len(), 66);
    sig
}

#[test]
fn yuka_system2_h1_requires_export_and_matches_embedded_slot() {
    let base = 0x0040_0000usize;
    let is_dbcs_lead_ex = 0x0041_2000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, is_dbcs_lead_ex);
    let sig = h1_signature(slot as u32);
    let mut bytes = vec![0x90; 0x100];
    bytes[0x50..0x50 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);

    assert!(matches!(
        insert_yuka_system2_h1(&input, None),
        DiscoveryResult::NoMatch
    ));

    assert!(matches!(
        insert_yuka_system2_h1(&input, Some(0x0099_9999)),
        DiscoveryResult::NoMatch
    ));

    let res = insert_yuka_system2_h1(&input, Some(is_dbcs_lead_ex));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x50);
    assert_eq!(candidates[0].config.name, "caramelbox");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
    assert_eq!(hp.index, 0);
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
}

#[test]
fn yuka_system2_h1_filter_removes_at_markers() {
    let hp = HookParam::default();
    let mut buf = FilterBuffer::from_bytes(b"a@b@c");
    yuka_system2_h1_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"abc");
}

#[test]
fn discover_with_export_runs_both_independent_chains() {
    let base = 0x0040_0000usize;
    let is_dbcs_lead_ex = 0x0041_2000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, is_dbcs_lead_ex);
    let h1_sig = h1_signature(slot as u32);
    let yuka2_sig = [
        0x55, 0x8b, 0xec, 0x8b, 0x45, 0x08, 0x8b, 0x4d, 0x0c, 0x8a, 0x11, 0x88, 0x10, 0x5d, 0xc3,
    ];
    let mut bytes = vec![0x90; 0x200];
    bytes[0x50..0x50 + h1_sig.len()].copy_from_slice(&h1_sig);
    bytes[0x100..0x100 + yuka2_sig.len()].copy_from_slice(&yuka2_sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);

    let res = YukaSystem2Adapter.discover_with_export(&input, Some(is_dbcs_lead_ex));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].config.name, "caramelbox");
    assert_eq!(candidates[0].address, base + 0x50);
    assert_eq!(candidates[1].config.name, "YukaSystem2");
    assert_eq!(candidates[1].address, base + 0x100);

    let no_export = YukaSystem2Adapter.discover_with_export(&input, None);
    let candidates = no_export.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "YukaSystem2");
}

#[test]
fn yuka_system1_finds_wildcard_state_reset_and_uses_eax() {
    let base = 0x0040_0000usize;
    let sig = [
        0x80, 0x3d, 0x11, 0x22, 0x33, 0x44, 0x01, 0x75, 0x11, 0xb9, 0x55, 0x66, 0x77, 0x88, 0xc6,
        0x05, 0x99, 0xaa, 0xbb, 0xcc, 0x00,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x30..0x30 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_yuka_system1(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x30);
    assert_eq!(candidates[0].config.name, "YukaSystem1");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Eax.reg_offset());
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::KNOWN_UNSTABLE));

    let fallback = YukaSystem2Adapter.discover(&input);
    assert_eq!(fallback.candidates()[0].address, base + 0x30);
}

#[test]
fn yuka_system1_filter_appends_space_and_removes_ruby() {
    let hp = HookParam::default();
    let mut with_ruby = FilterBuffer::from_bytes("あ@r(2,はと)い".as_bytes());
    yuka_system1_filter(&mut with_ruby, &hp);
    assert_eq!(with_ruby.as_bytes(), "あい ".as_bytes());

    let mut no_space = FilterBuffer::from_bytes(&[0, 0]);
    yuka_system1_filter(&mut no_space, &hp);
    assert_eq!(no_space.as_bytes(), &[0, 0]);
}

#[test]
fn yuka_filter_drops_ascii_and_keeps_japanese() {
    let hp = HookParam::default();

    let mut a = FilterBuffer::from_bytes(b"hello");
    yuka_system2_filter(&mut a, &hp);
    assert!(a.is_empty());

    let mut b = FilterBuffer::from_bytes("あいうえお".as_bytes());
    yuka_system2_filter(&mut b, &hp);
    assert_eq!(b.as_bytes(), "あいうえお".as_bytes());

    let mut c = FilterBuffer::from_bytes("あ@r(1,ふりがな)いう".as_bytes());
    yuka_system2_filter(&mut c, &hp);
    assert!(c.is_empty());
}
