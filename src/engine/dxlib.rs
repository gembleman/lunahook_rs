use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, char_replacer_bytes, string_filter_bytes};
use crate::params::{HookParam, HookType};

pub const DXLIB_SIG: &str = "F7 C6 ?? ?? ?? ?? 75 ?? 8B D9 C1 E9 02 75 ?? EB ??";

pub fn dxlib_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_replacer_bytes(buffer, b"%N"[0], b' ');
    string_filter_bytes(buffer, b"%K");
    string_filter_bytes(buffer, b"%P");
}

impl HookConfig {
    pub fn dxlib() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "DxLib",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Esi),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(dxlib_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DxLibAdapter;

impl DxLibAdapter {
    pub const fn name(self) -> &'static str {
        "DxLib"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("*.bcx")
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("*.bcx").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(DXLIB_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::dxlib(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(DxLibAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/dxlib.rs"]
mod tests;
