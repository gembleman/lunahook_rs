use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn bytes_of(signature: &str) -> Vec<u8> {
    signature
        .split(' ')
        .map(|b| u8::from_str_radix(b, 16).unwrap_or(0x11))
        .collect()
}

fn image(parts: &[(usize, &str)]) -> ScanEvidence {
    let mut bytes = vec![0xcc; 0x400];
    for &(offset, signature) in parts {
        let part = bytes_of(signature);
        bytes[offset..offset + part.len()].copy_from_slice(&part);
    }
    let range = ScanRange::new(0x40000, bytes, true).unwrap();
    ScanEvidence::new(Architecture::X64, [range])
}

fn found(data: &ScanEvidence) -> (usize, ExtractionSource) {
    match SmashAdapter.discover(data) {
        DiscoveryResult::Found(c) => (c[0].address, c[0].config.extraction.source),
        other => panic!("{other:?}"),
    }
}

#[test]
fn set_text_wins_over_the_wrapper() {
    let data = image(&[(0x40, WRAPPER_SIG), (0x200, SET_TEXT_SIG)]);
    assert_eq!(
        found(&data),
        (0x40200, ExtractionSource::Register(Register::R8))
    );
}

#[test]
fn wrapper_is_the_fallback_and_a_near_miss_is_rejected() {
    let data = image(&[(0x40, WRAPPER_SIG)]);
    assert_eq!(
        found(&data),
        (0x40040, ExtractionSource::Register(Register::Rdx))
    );
    assert_eq!(SmashAdapter.discover(&image(&[])), DiscoveryResult::NoMatch);
}

#[test]
fn detect_accepts_either_file() {
    for file in ["null-ge-win64vc14-release-dynamic.dll", "smashboot.dat"] {
        let evidence = DetectionEvidence::new(Architecture::X64, [file]);
        assert_eq!(SmashAdapter.detect(&evidence), DetectionResult::Match);
    }
    let other = DetectionEvidence::new(Architecture::X64, ["null-ge-static.dll"]);
    assert_eq!(SmashAdapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn hook_has_an_embed_write_back() {
    let config = HookConfig::smash(Register::R8);
    assert!(crate::embed::has_embed_write_back(
        config.hook_type,
        false,
        false,
        config.extraction.padding,
    ));
}
