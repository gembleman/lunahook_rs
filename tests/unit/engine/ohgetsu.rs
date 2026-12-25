use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_all_pac_files() {
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["script.pac", "se.pac", "visual.pac", "voice1.pac"],
    );
    assert_eq!(OhgetsuAdapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["script.pac"]);
    assert_eq!(OhgetsuAdapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn hook1_resolves_enclosing_function_with_text_fun() {
    let base = 0x00400000usize;
    let sig = [
        0x8b, 0x46, 0x10, 0x8b, 0x47, 0x0c, 0x8b, 0x48, 0x08, 0x8b, 0x55, 0xc1, 0xfa, 0x02, 0xf3,
        0xa5, 0x8b, 0x58, 0x83, 0xe3, 0x03, 0xf3, 0xa4, 0x8b, 0x41, 0x08, 0x03, 0xc2, 0x10, 0xc6,
        0x00, 0x00,
    ];
    let mut bytes = vec![0x41; 0x200];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);

    bytes[0xD0 - 4..0xD0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = OhgetsuAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0xD0);
    assert!(candidates[0].config.text_fun.is_some());
}

#[test]
fn six_uses_length_offset_two_with_pipe_filter() {
    let base = 0x00400000usize;
    let sig = [
        0x6a, 0x46, 0x8b, 0x4d, 0xf4, 0x6b, 0xc9, 0x46, 0x81, 0xc1, 0x10, 0x00, 0x00, 0x00, 0x51,
        0x8b, 0x55, 0xf4, 0x83, 0xea, 0x05, 0x6b, 0xd2, 0x46, 0x81, 0xc2, 0x20, 0x00, 0x00, 0x00,
        0x52, 0xe8,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x20..0x20 + sig.len()].copy_from_slice(&sig);

    bytes[0x08] = 0x55;
    bytes[0x09] = 0x8b;
    bytes[0x0a] = 0xec;
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = OhgetsuAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x08);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.length_offset, 2);
    assert_eq!(hp.offset, 4);
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn five_is_a_direct_read_at_the_buffer_global() {
    let base = 0x00400000usize;
    let mut sig = vec![0x6a, 0x20, 0x6a, 0x00, 0x68];
    sig.extend_from_slice(&0x00600000u32.to_le_bytes());
    sig.extend_from_slice(&[0xe8, 0x00, 0x00, 0x00, 0x00, 0x83, 0xc4, 0x0c]);
    sig.extend_from_slice(&[0x68, 0x40, 0x01, 0x00, 0x00, 0x6a, 0x00, 0x68]);
    sig.extend_from_slice(&0x00562000u32.to_le_bytes());
    sig.extend_from_slice(&[0xe8, 0x00, 0x00, 0x00, 0x00]);

    let mut bytes = vec![0x90; 0x100];
    bytes[0x10..0x10 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = OhgetsuAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00562000);
    assert!(candidates[0].config.is_direct_read());
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn h8_uses_full_string_with_vtag_filter() {
    let base = 0x00400000usize;
    let sig = "53 56 57 68 04 04 00 00 E8 AE 11 01 00 8B 7C 24 18 8B D0 8B 44 24 14 83 C9 FF 89 02 33 C0 83 C4 04 8D 5A 04 F2 AE F7 D1 2B F9 52 8B C1 8B F7 8B FB C1 E9 02 F3 A5 8B C8 83 E1 03 F3 A4 8B 0D 94 0D 44 00 E8 08 13 00 00 8B 0D 94 0D 44 00 5F 5E 5B 83 79 14 64 7E 1D E8 A4 14 00 00 85 C0 74 09 50 E8 4A 11 01 00 83 C4 04 8B 0D 94 0D 44 00 E9 3C 13 00 00 C3";
    let sig_bytes: Vec<u8> = sig
        .split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect();
    let mut bytes = vec![0x90; sig_bytes.len() + 0x80];
    bytes[0x40..0x40 + sig_bytes.len()].copy_from_slice(&sig_bytes);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = OhgetsuAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x40);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::FULL_STRING));
    assert!(candidates[0].config.filter.is_some());
}
