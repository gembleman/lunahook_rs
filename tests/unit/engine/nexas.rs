use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_pac_with_thumbnail() {
    let both = DetectionEvidence::new(Architecture::X86, vec!["game.pac", "Thumbnail.pac"]);
    assert_eq!(NeXASAdapter.detect(&both), DetectionResult::Match);
    let thumb5 = DetectionEvidence::new(Architecture::X86, vec!["data.pac", "Thumbnail5.pac"]);
    assert_eq!(NeXASAdapter.detect(&thumb5), DetectionResult::Match);
    let no_thumb = DetectionEvidence::new(Architecture::X86, vec!["game.pac"]);
    assert_eq!(NeXASAdapter.detect(&no_thumb), DetectionResult::NoMatch);

    let no_pac = DetectionEvidence::new(Architecture::X86, vec!["game.bin"]);
    assert_eq!(NeXASAdapter.detect(&no_pac), DetectionResult::NoMatch);
}

#[test]
fn n2_uses_data_indirect_register_ecx_with_at_filter() {
    let base = 0x00400000usize;
    let sig = [
        0x8b, 0x56, 0x68, 0x8a, 0x04, 0x3a, 0x8d, 0x0c, 0x3a, 0x33, 0xdb, 0x3c, 0x40,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x30..0x30 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = NeXASAdapter.discover(&input);

    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x30 + 9);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -12);
    assert_eq!(hp.index, 0);
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn n3_resolves_second_atv_push_to_enclosing_function() {
    let base = 0x00400000usize;
    let text_addr = base + 0x80;

    let mut bytes = vec![0x41; 0x200];
    bytes[0x40] = b'@';
    bytes[0x41] = b'v';
    bytes[0x80] = b'@';
    bytes[0x81] = b'v';

    bytes[0x150] = 0x68;
    bytes[0x151..0x155].copy_from_slice(&(text_addr as u32).to_le_bytes());
    bytes[0x13c..0x140].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = NeXASAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x140);
    assert_eq!(candidates[0].config.name, "NeXAS4");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::USING_STRING));
}

#[test]
fn b4_hooks_plus_three_with_eax_text_union() {
    let base = 0x00400000usize;
    let sig = [
        0x8b, 0x45, 0x00, 0x3b, 0xd0, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x83, 0x78, 0x14, 0x0f,
        0x8b, 0x48, 0x10, 0x76, 0x02, 0x8b, 0x00,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x20..0x20 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = NeXASAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x20 + 3);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::CODEC_UTF8));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(candidates[0].config.text_fun.is_some());
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn a3_hooks_baldr_heart_call_with_eax_register() {
    let base = 0x00400000usize;
    let mut sig = vec![
        0x72, 0x02, 0x8b, 0x00, 0x50, 0x8d, 0x8d, 0x00, 0xfc, 0xff, 0xff, 0x68, 0x00, 0x04, 0x00,
        0x00, 0x51, 0xe8,
    ];
    sig.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    assert_eq!(sig.len(), 22);
    let mut bytes = vec![0x90; 0x100];
    bytes[0x10..0x10 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = NeXASAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10 + 17);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -8);
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn glyph_a_part1_resolves_backward_prologue_with_ecx_struct_text_fun() {
    let base = 0x00400000usize;
    let glyph_a = base + 0x7000;

    let slot = base + 0x3000;

    let mut bytes = vec![0x41; 0x4000];
    bytes[0x200] = 0xff;
    bytes[0x201] = 0x15;
    bytes[0x202..0x206].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[0x3000..0x3004].copy_from_slice(&(glyph_a as u32).to_le_bytes());

    let mut sig = vec![
        0x83, 0x7e, 0x18, 0x10, 0x72, 0x05, 0x8b, 0x76, 0x04, 0xeb, 0x03, 0x83, 0xc6, 0x04, 0x56,
        0xe8,
    ];
    sig.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    bytes[0x1d0..0x1d0 + sig.len()].copy_from_slice(&sig);
    bytes[0x1bc..0x1c0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = NeXASAdapter.discover_with_export(&input, Some(glyph_a));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1c0);
    assert_eq!(candidates[0].config.name, "NeXAS_1");
    assert!(candidates[0].config.text_fun.is_some());
}

#[test]
fn glyph_a_call_hooks_the_call_site_with_ansi_be_stack_one() {
    let base = 0x00400000usize;
    let glyph_a = base + 0x7000;
    let slot = base + 0x3000;
    let mut bytes = vec![0x90; 0x4000];
    bytes[0x200] = 0xff;
    bytes[0x201] = 0x15;
    bytes[0x202..0x206].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[0x3000..0x3004].copy_from_slice(&(glyph_a as u32).to_le_bytes());
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = NeXASAdapter.discover_with_export(&input, Some(glyph_a));
    let candidates = res.candidates();
    assert!(
        candidates
            .iter()
            .any(|c| c.address == base + 0x200 && c.config.name == "NeXAS")
    );
    let hp = candidates
        .iter()
        .find(|c| c.config.name == "NeXAS")
        .unwrap()
        .config
        .hook_param(base + 0x200)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
}

#[test]
fn nexas4_filter_sub_tags_but_keeps_atv_lines() {
    let mut buf = FilterBuffer::from_bytes(b"@v09020004\x81\x75hello");
    nexas4_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"\x81\x75hello");
    let mut dropped = FilterBuffer::from_bytes(b"@name");
    nexas4_filter(&mut dropped, &HookParam::default());
    assert!(dropped.is_empty());
    let mut kept = FilterBuffer::from_bytes(b"plain");
    nexas4_filter(&mut kept, &HookParam::default());
    assert_eq!(kept.as_bytes(), b"plain");
}

#[test]
fn nexas5_filter_strips_control_codes_and_name_tag() {
    let mut buf = FilterBuffer::from_bytes(
            b"\x8c\xb4\x89\xef\x94\x47@n@v09020004\x81\x75\x81\x41\x81\x42\x81\x43\x81\x44\x81\x68@*name@00@\x94\x41\x93\x42\x8d\x5e@*@\x82\xb3\x82\xf1\x82\xe0\x82\xb3@k",
        );
    nexas5_filter(&mut buf, &HookParam::default());
    let out = String::from_utf8_lossy(buf.as_bytes());
    assert!(!out.contains("@v"));
    assert!(!out.contains("@k"));
    assert!(!out.contains("@n"));
    assert!(!buf.as_bytes().contains(&b'@'));
}

#[test]
fn text_union_a_reads_inline_text_from_real_memory() {
    let mut inline = [0u8; 0x20];
    inline[0..5].copy_from_slice(b"abcd\0");
    inline[0x10..0x14].copy_from_slice(&4u32.to_le_bytes());
    inline[0x18..0x1c].copy_from_slice(&4u32.to_le_bytes());
    let tu = inline.as_ptr() as usize;
    assert_eq!(read_text_union_a(tu), b"abcd");
}
