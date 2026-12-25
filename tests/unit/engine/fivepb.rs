use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ExportEvidence, ScanRange};
use crate::params::HookType;

#[test]
fn detect_requires_any_cpk_or_mpk() {
    let adapter = FivePbAdapter::new();
    let root = DetectionEvidence::new(Architecture::X64, ["game.cpk"]);
    assert_eq!(adapter.detect(&root), DetectionResult::Match);
    let data = DetectionEvidence::new(Architecture::X64, ["data/movie.mpk"]);
    assert_eq!(adapter.detect(&data), DetectionResult::Match);
    let nested = DetectionEvidence::new(Architecture::X64, ["data/sub/game.cpk"]);
    assert_eq!(adapter.detect(&nested), DetectionResult::NoMatch);
    let wrong = DetectionEvidence::new(Architecture::X64, ["game.arc"]);
    assert_eq!(adapter.detect(&wrong), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn x86_is_explicitly_unsupported() {
    let input = DetectionEvidence::new(Architecture::X86, ["game.cpk"]);
    assert_wrong_arch(
        FivePbAdapter::new().detect(&input),
        Architecture::X64,
        Architecture::X86,
    );
}

#[test]
fn discover_resolves_ucrtbase_strncat_export() {
    let input = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("ucrtbase.dll", "strncat", 0x1000_1000),
            ExportSymbol::new("ucrtbase.dll", "strcat", 0x1000_2000),
        ],
    );
    let candidates = FivePbAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1000_1000);
    let config = candidates[0].config;
    assert_eq!(config.name, "strncat");
    assert_eq!(
        config.hook_type,
        HookType::USING_STRING
            .union(HookType::CODEC_UTF8)
            .union(HookType::NO_CONTEXT)
    );
    assert_eq!(
        config.extraction.length_offset,
        Some(LengthOffset::new(3).unwrap())
    );
    assert_eq!(
        config.extraction.source.hook_offset(),
        Some(X64StackSlot(2).byte_offset().unwrap() as i32)
    );
    assert_eq!(
        config.split,
        Some(SplitSpec {
            source: ExtractionSource::Stack(StackSlot::X64(X64StackSlot(1))),
            indirect: None,
        })
    );

    let param = config.hook_param(0x1000_1000).unwrap();
    assert!(param.flags.contains(HookType::USING_SPLIT));
    assert!(!param.flags.contains(HookType::SPLIT_INDIRECT));
    assert_eq!(param.length_offset, 3);
    assert_eq!(param.split, X64StackSlot(1).byte_offset().unwrap() as i32);
}

#[test]
fn discover_symbol_is_case_sensitive_module_is_not() {
    let wrong_symbol = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new("ucrtbase.dll", "Strncat", 0x1000)],
    );
    assert_eq!(
        FivePbAdapter::new().discover(&wrong_symbol),
        DiscoveryResult::NoMatch
    );

    let wrong_module = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new("msvcrt.dll", "strncat", 0x1000)],
    );
    assert_eq!(
        FivePbAdapter::new().discover(&wrong_module),
        DiscoveryResult::NoMatch
    );

    let upper = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new("UCRTBASE.DLL", "strncat", 0x1000)],
    );
    assert_eq!(FivePbAdapter::new().discover(&upper).candidates().len(), 1);
}

#[test]
fn filter_turns_percent_n_into_newlines() {
    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_bytes(b"line1%Nline2");
    fivepb_strncat_filter(&mut buffer, &hp);
    assert_eq!(buffer.as_bytes(), b"line1\nline2");
}

fn mages_ff_range() -> ScanRange {
    let sig =
        crate::discovery::BytePattern::parse("85 ?? 74 ?? 41 83 ?? 01 74 ?? 41 83 ?? 04 74 ?? 41")
            .expect("valid pattern");
    let mut bytes = vec![0xCC; 0x40];
    bytes.extend_from_slice(sig.bytes());
    let pos = 0x40 + 2;
    bytes[pos + 1] = 0x10;
    let landing = pos + 0x10 + 2;
    while bytes.len() < landing + 4 {
        bytes.push(0xCC);
    }
    bytes[landing..landing + 3].copy_from_slice(&[0x0F, 0xB6, 0x13]);
    bytes.push(0xCC);
    ScanRange::new(0x1400_0000, bytes, true).unwrap()
}

#[test]
fn discover_full_prefers_mages_over_the_strncat_export() {
    let scan = ScanEvidence::new(Architecture::X64, [mages_ff_range()]);
    let exports = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new("ucrtbase.dll", "strncat", 0x1000_1000)],
    );
    let candidates = FivePbAdapter::new()
        .discover_full(&scan, &exports)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "MAGES");
    assert_ne!(candidates[0].address, 0x1000_1000);
}

#[test]
fn discover_full_falls_back_to_strncat_when_mages_misses() {
    let scan = ScanEvidence::new(Architecture::X64, [] as [ScanRange; 0]);
    let exports = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new("ucrtbase.dll", "strncat", 0x1000_1000)],
    );
    let candidates = FivePbAdapter::new()
        .discover_full(&scan, &exports)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "strncat");
    assert_eq!(candidates[0].address, 0x1000_1000);
}
