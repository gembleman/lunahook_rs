use super::*;
use crate::engine::{ScanEvidence, ScanRange};

fn data(arch: Architecture, module: &str, bytes: &[u8]) -> ScanEvidence {
    let range = ScanRange::new(0x40000, bytes.to_vec(), true)
        .unwrap()
        .with_module(module);
    ScanEvidence::new(arch, [range])
}

const HIT: &[u8] = &[0x90, 0x89, 0x01, 0x33, 0xc9, 0x85, 0xdb];

#[test]
fn hooks_the_pattern_inside_the_module() {
    let input = data(Architecture::X86, "sakanagl.dll", HIT);
    assert_eq!(
        SakanaglX86Adapter.detect_with_scan(&input),
        Some(DetectionResult::Match)
    );
    let DiscoveryResult::Found(c) = SakanaglX86Adapter.discover(&input) else {
        panic!("not found");
    };
    assert_eq!(c[0].address, 0x40001);
    assert_eq!(c[0].config, HookConfig::sakanagl_x86());
    assert_eq!(
        c[0].config.extraction.source,
        ExtractionSource::Register(Register::Edx)
    );
}

#[test]
fn rejects_other_module_near_miss_and_x64() {
    let other = data(Architecture::X86, "other.dll", HIT);
    assert_eq!(SakanaglX86Adapter.detect_with_scan(&other), None);
    assert_eq!(
        SakanaglX86Adapter.discover(&other),
        DiscoveryResult::NoMatch
    );
    let miss = data(Architecture::X86, "sakanagl.dll", &HIT[..6]);
    assert_eq!(SakanaglX86Adapter.discover(&miss), DiscoveryResult::NoMatch);
    let wide = data(Architecture::X64, "sakanagl.dll", HIT);
    assert!(matches!(
        SakanaglX86Adapter.discover(&wide),
        DiscoveryResult::Unsupported { .. }
    ));
}

#[test]
fn embed_uses_the_overwrite_flag_and_not_the_x64_callback() {
    assert!(HookConfig::sakanagl_x86().embed_fun().is_none());
}
