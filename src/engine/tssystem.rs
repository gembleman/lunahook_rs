use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::process_basename;
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    EngineAdapter, ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SIG: &str = "B9 42 00 00 00 F3 A5";

impl HookConfig {
    pub fn tssystem() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TSSystem",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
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
pub struct TsSystemAdapter;

impl TsSystemAdapter {
    pub const fn name(self) -> &'static str {
        "TSSystem"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("TSSystem.exe").matches_any(input) {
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
                    .and_then(|a| find_enclosing_aligned_function(range, a, MAX_FUNCTION_SIZE))
                {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::tssystem(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

impl EngineAdapter for TsSystemAdapter {
    type Candidate = HookCandidate;

    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn discover(&self, input: &dyn ScanInput) -> DiscoveryResult {
        (*self).discover(input)
    }

    fn detect_with_scan(&self, input: &dyn ScanInput) -> Option<DetectionResult> {
        super::require_arch!(input, Architecture::X86, DetectionResult, option);
        let process = input.process_name()?;
        if process_basename(process).contains("TSSystem") {
            Some(DetectionResult::Match)
        } else {
            None
        }
    }

    fn is_engine_certain(&self) -> bool {
        (*self).is_engine_certain()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/tssystem.rs"]
mod tests;
