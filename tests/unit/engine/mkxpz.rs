use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ExportEvidence};
use crate::params::HookType;

#[test]
fn detect_uses_resource_string() {
    let input = DetectionEvidence::new(Architecture::X64, ["Game.exe"]);
    assert_eq!(MkxpzAdapter::new().detect(&input), DetectionResult::NoMatch);
    let resource =
        DetectionEvidence::new(Architecture::X64, ["Game.exe"]).with_resource_strings(["mkxp-z"]);
    assert_eq!(
        MkxpzAdapter::new().detect(&resource),
        DetectionResult::Match
    );
}

#[test]
fn x86_is_explicitly_unsupported() {
    let input = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_wrong_arch(
        MkxpzAdapter::new().detect(&input),
        Architecture::X64,
        Architecture::X86,
    );
}

#[test]
fn discover_hooks_both_ruby310_exports() {
    let input = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new(
                "x64-msvcrt-ruby310.dll",
                "onigenc_get_right_adjust_char_head_with_prev",
                0x1000_1000,
            ),
            ExportSymbol::new(
                "x64-msvcrt-ruby310.dll",
                "onigenc_get_prev_char_head",
                0x1000_2000,
            ),
        ],
    );
    let candidates = MkxpzAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, 0x1000_1000);
    assert_eq!(candidates[1].address, 0x1000_2000);
    for candidate in &candidates {
        assert_eq!(candidate.config.name, "MKXPZ");
        assert_eq!(
            candidate.config.hook_type,
            HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::FULL_STRING)
        );
    }
}

#[test]
fn discover_module_name_is_case_insensitive_symbol_is_not() {
    let wrong_case_module = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "X64-MSVCRT-RUBY310.DLL",
            "onigenc_get_prev_char_head",
            0x1000,
        )],
    );
    assert_eq!(
        MkxpzAdapter::new()
            .discover(&wrong_case_module)
            .candidates()
            .len(),
        1
    );

    let wrong_case_symbol = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "x64-msvcrt-ruby310.dll",
            "Onigenc_Get_Prev_Char_Head",
            0x1000,
        )],
    );
    assert_eq!(
        MkxpzAdapter::new().discover(&wrong_case_symbol),
        DiscoveryResult::NoMatch
    );

    let unrelated_module = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "other.dll",
            "onigenc_get_prev_char_head",
            0x1000,
        )],
    );
    assert_eq!(
        MkxpzAdapter::new().discover(&unrelated_module),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn mkxpz_filter_strips_paths_and_tags() {
    let hp = HookParam::new(0);

    let mut characters = FilterBuffer::from_bytes(b"Characters/hero name");
    mkxpz_filter(&mut characters, &hp);
    assert!(characters.is_empty());

    let mut pictures = FilterBuffer::from_bytes(b"Pictures/bg01");
    mkxpz_filter(&mut pictures, &hp);
    assert!(pictures.is_empty());

    let mut graphics = FilterBuffer::from_bytes(b"Graphics/title");
    mkxpz_filter(&mut graphics, &hp);
    assert!(graphics.is_empty());

    let mut text = FilterBuffer::from_bytes(br"<b>\tg[Alice]\nhello \ruby[1]world\|!");
    mkxpz_filter(&mut text, &hp);

    assert_eq!(text.as_bytes(), b"Alice\n\\nhello world!");
}
