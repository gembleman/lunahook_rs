use super::*;
use crate::engine::test_support::{assert_wrong_arch, detection, evidence, executable};
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_the_system_pair_or_a_numbered_file() {
    let adapter = AbelAdapter;

    assert_eq!(
        adapter.detect(&detection(&["system", "system.dat"])),
        DetectionResult::Match
    );

    assert_eq!(
        adapter.detect(&detection(&["system.dat"])),
        DetectionResult::NoMatch
    );

    assert_eq!(
        adapter.detect(&detection(&["voice01"])),
        DetectionResult::Match
    );

    assert_eq!(
        adapter.detect(&detection(&["readme.txt"])),
        DetectionResult::NoMatch
    );

    let x64 = DetectionEvidence::new(Architecture::X64, ["system", "system.dat"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_walks_back_from_the_pattern_to_the_push_site() {
    let adapter = AbelAdapter;
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];

    bytes[0x2000..0x2008].copy_from_slice(&CHARACTER);

    bytes[0x1f90] = 0x6a;
    bytes[0x1f91] = 0xff;
    bytes[0x1f60] = 0x6a;
    bytes[0x1f61] = 0xff;
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter.discover(&input).candidates().to_vec();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1f90);
    assert_eq!(candidates[0].config.name, "Abel");
}

#[test]
fn discover_ignores_pushes_outside_the_window_and_missing_patterns() {
    let adapter = AbelAdapter;
    let base = 0x100000usize;

    let mut far = vec![0x41; 0x4000];
    far[0x2000..0x2008].copy_from_slice(&CHARACTER);
    far[0x1e00] = 0x6a;
    far[0x1e01] = 0xff;
    assert_eq!(
        adapter.discover(&evidence(vec![executable(base, far)])),
        DiscoveryResult::NoMatch
    );

    assert_eq!(
        adapter.discover(&evidence(vec![executable(base, vec![0x41; 0x4000])])),
        DiscoveryResult::NoMatch
    );

    let x64 = ScanEvidence::new(Architecture::X64, []);
    assert!(matches!(
        adapter.discover(&x64),
        DiscoveryResult::Unsupported { .. }
    ));
}

#[test]
fn abel_config_preserves_original_flags_and_filter() {
    let config = HookConfig::abel();
    assert_eq!(config.architecture, Architecture::X86);
    assert_eq!(
        config.hook_type,
        HookType::USING_STRING | HookType::NO_CONTEXT
    );
    assert_eq!(
        config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
    assert!(config.filter.is_some());
    let param = config.hook_param(0x1000).unwrap();
    assert_eq!(param.offset, 4);
    assert!(param.flags.contains(HookType::NO_CONTEXT));

    let mut lone = FilterBuffer::from_bytes(b"\n");
    abel_filter(&mut lone, &param);
    assert!(lone.is_empty());
    let mut pair = FilterBuffer::from_bytes(b"\n\n");
    abel_filter(&mut pair, &param);
    assert_eq!(pair.as_bytes(), b"\n\n");
    let mut word = FilterBuffer::from_bytes(b"text");
    abel_filter(&mut word, &param);
    assert_eq!(word.as_bytes(), b"text");
}
