use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

const SIG: &str = "50 E8 ?? ?? ?? ?? 83 C4 04 85 C0 74 32 81 7C 24 10 ?? ?? ?? ??";

pub fn ciel_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.len() == 1 {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn ciel() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Ciel",
            hook_type: HookType::DATA_INDIRECT | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edi),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 0 },
            ),
            split: None,
            filter: Some(ciel_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CielAdapter;

impl CielAdapter {
    pub const fn name(self) -> &'static str {
        "Ciel"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("sys/kidoku.dat").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::ciel(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(CielAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/ciel.rs"]
mod tests;
