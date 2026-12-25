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
use crate::params::HookType;

const SIG: &str = "E8 ?? ?? ?? ?? 85 C0 0F 85 ?? ?? ?? ?? 5F 5E 5D 5B 81 C4 0C 01 00 00 C3";

impl HookConfig {
    pub fn nijyuei() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Nijyuei",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NijyueiAdapter;

impl NijyueiAdapter {
    pub const fn name(self) -> &'static str {
        "Nijyuei"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Nijyuei.kpd").matches_any(input) {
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
                if let Some(addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|a| a.checked_add(5))
                {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::nijyuei(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(NijyueiAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/nijyuei.rs"]
mod tests;
