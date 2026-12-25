use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_matches_data_dat() {
    let ok = DetectionEvidence::new(Architecture::X86, vec!["Data/script.dat"]);
    assert_eq!(EntisGlsAdapter.detect(&ok), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(EntisGlsAdapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn h1_resolves_enclosing_function_with_embed_flags() {
    let base = 0x00400000usize;
    let sig = [
        0x66, 0x83, 0xf9, 0x41, 0x72, 0x06, 0x66, 0x83, 0xf9, 0x5a, 0x76, 0x0c, 0x66, 0x83, 0xf9,
        0x61, 0x72, 0x12, 0x66, 0x83, 0xf9, 0x7a, 0x77, 0x0c,
    ];
    let mut bytes = vec![0x41; 0x200];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    bytes[0xe0 - 4..0xe0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = EntisGlsAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0xe0);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::EMBED_AFTER_NEW));
    assert_eq!(
        candidates[0].config.embed_hook_font(),
        crate::embed::HookFontType::F_GET_GLYPH_OUTLINE_W
    );
}

#[test]
fn h2_hooks_prologue_with_eax_register_utf16() {
    let base = 0x00400000usize;
    let sig = [
        0x55, 0x8b, 0xec, 0x83, 0xec, 0x0c, 0x8b, 0xc8, 0x0f, 0xb7, 0x00, 0x57, 0x8b, 0x7d, 0x0c,
        0x89, 0x55, 0xfc, 0x66, 0x85, 0xc0, 0x74, 0x01, 0xeb, 0x07, 0x8d, 0xa4, 0x24, 0x00, 0x00,
        0x00, 0x00, 0x83, 0xc1, 0x02, 0x89, 0x4d, 0xf4, 0x66, 0x83, 0xf8, 0x0d,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x20..0x20 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = EntisGlsAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x20);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -8);
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(candidates[0].config.embed_hook_font().is_empty());
}
