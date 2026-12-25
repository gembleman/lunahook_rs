use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ExportSymbol,
};
use crate::filters::{FilterBuffer, string_replacer_bytes};
use crate::params::HookParam;
use crate::stringutils::{re_sub_bytes, start_with_bytes};

impl HookConfig {
    const fn mkxpz() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "MKXPZ",
            hook_type: crate::params::HookType::USING_STRING
                .union(crate::params::HookType::CODEC_UTF8)
                .union(crate::params::HookType::FULL_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(mkxpz_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn mkxpz_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes();
    if start_with_bytes(s, b"Characters/")
        || start_with_bytes(s, b"Pictures/")
        || start_with_bytes(s, b"Graphics/")
    {
        buffer.clear();
        return;
    }
    let s = re_sub_bytes(s, "<.*?>", "");
    let s = re_sub_bytes(&s, r"\\tg\[(.*?)\]", "$1\n");
    let s = re_sub_bytes(&s, r"\\\w+\[\d+\]", "");
    buffer.assign_bytes(&s);
    string_replacer_bytes(buffer, b"\\|", b"");
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MkxpzAdapter;

impl MkxpzAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "MKXPZ"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::ResourceStr("mkxp-z")
    }

    pub fn discover(self, input: &dyn ExportInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let mut candidates = Vec::new();
        for export in input.exports() {
            if !is_ruby310_export(export) {
                continue;
            }
            candidates.push(HookCandidate {
                address: export.address,
                config: HookConfig::mkxpz(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn is_ruby310_export(export: &ExportSymbol) -> bool {
    if !export.module.eq_ignore_ascii_case("x64-msvcrt-ruby310.dll") {
        return false;
    }
    matches!(
        export.symbol.as_str(),
        "onigenc_get_right_adjust_char_head_with_prev" | "onigenc_get_prev_char_head"
    )
}
#[cfg(test)]
#[path = "../../tests/unit/engine/mkxpz.rs"]
mod tests;
