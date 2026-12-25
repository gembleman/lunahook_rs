use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SIG: &str = "8B 44 24 10 66 0F B6 08 66 0F B6 50 01 C1 E1 08 03 CA 66 81 F9 0A 0D 74";

impl HookConfig {
    pub fn jisatu101() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Jisatu101",
            hook_type: HookType::DATA_INDIRECT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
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
pub struct Jisatu101Adapter;

impl Jisatu101Adapter {
    pub const fn name(self) -> &'static str {
        "Jisatu101"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("101.exe").matches_any(input) {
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
                    .and_then(|a| find_enclosing_aligned_function(range, a, 0x100))
                {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::jisatu101(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(Jisatu101Adapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/jisatu101.rs"]
mod tests;
