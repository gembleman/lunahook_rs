use super::*;
use crate::engine::{ScanEvidence, ScanRange};

const BASE: usize = 0x400000;

fn image(with_format: bool) -> Vec<u8> {
    let mut bytes = vec![0x90u8; 0x100];
    if with_format {
        bytes[0x10..0x13].copy_from_slice(&[0x55, 0x57, 0x56]);
        let string = 0x80;
        bytes[0x20..0x24].copy_from_slice(&((BASE + string) as u32).to_le_bytes());
        bytes[string..string + FORMAT.len()].copy_from_slice(FORMAT);
    }
    bytes
}

fn data(arch: Architecture, bytes: Vec<u8>) -> ScanEvidence {
    ScanEvidence::new(arch, [ScanRange::new(BASE, bytes, true).unwrap()])
}

fn found(input: &ScanEvidence, strdup: Option<usize>) -> Vec<HookCandidate> {
    match Suika2X86Adapter.discover(input, strdup) {
        DiscoveryResult::Found(c) => c,
        other => panic!("{other:?}"),
    }
}

#[test]
fn installs_both_hooks_or_each_alone() {
    let both = found(&data(Architecture::X86, image(true)), Some(0x7000));
    assert_eq!(both.len(), 2);
    assert_eq!(
        (both[0].address, both[0].config.name),
        (0x7000, "Suika2_msvcrt")
    );
    assert_eq!(
        (both[1].address, both[1].config.name),
        (BASE + 0x10, "Suika2_06x")
    );
    assert_eq!(
        both[0].config.hook_type,
        HookType::USING_STRING.union(HookType::CODEC_UTF8)
    );
    assert!(both[1].config.hook_type.contains(HookType::NO_CONTEXT));
    for (candidate, slot) in both.iter().zip([1, 2]) {
        assert_eq!(
            candidate.config.extraction.source,
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot)))
        );
    }
    let only_strdup = found(&data(Architecture::X86, image(false)), Some(0x7000));
    assert_eq!(only_strdup.len(), 1);
    let only_format = found(&data(Architecture::X86, image(true)), None);
    assert_eq!(only_format[0].config.name, "Suika2_06x");
}

#[test]
fn rejects_near_miss_and_x64() {
    let mut miss = image(true);
    miss[0x12] = 0x50;
    assert_eq!(
        Suika2X86Adapter.discover(&data(Architecture::X86, miss), None),
        DiscoveryResult::NoMatch
    );
    assert!(matches!(
        Suika2X86Adapter.discover(&data(Architecture::X64, image(true)), Some(1)),
        DiscoveryResult::Unsupported { .. }
    ));
}

#[test]
fn detects_copyright_or_process_name() {
    let mut bytes = image(false);
    assert_eq!(
        Suika2X86Adapter.detect(&data(Architecture::X86, bytes.clone())),
        DetectionResult::NoMatch
    );
    let named = data(Architecture::X86, bytes.clone()).with_process_name(r"C:\g\Suika.EXE");
    assert_eq!(Suika2X86Adapter.detect(&named), DetectionResult::Match);
    bytes[0x40..0x40 + COPYRIGHT.len()].copy_from_slice(COPYRIGHT);
    assert_eq!(
        Suika2X86Adapter.detect(&data(Architecture::X86, bytes)),
        DetectionResult::Match
    );
}
