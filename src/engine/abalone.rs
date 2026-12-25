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

const SIG: &str = "8B 44 24 ?? 80 38 00 74";

impl HookConfig {
    pub fn abalone() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Abalone",
            hook_type: HookType::DATA_INDIRECT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 0 },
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
pub struct AbaloneAdapter;

impl AbaloneAdapter {
    pub const fn name(self) -> &'static str {
        "Abalone"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Archive.dat").matches_any(input) {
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
                    .and_then(|a| a.checked_add(4))
                {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::abalone(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(AbaloneAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/abalone.rs"]
mod tests;
