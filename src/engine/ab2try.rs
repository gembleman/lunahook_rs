use super::check::FileEvidence;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ab2TryAdapter;

impl Ab2TryAdapter {
    pub const fn name(self) -> &'static str {
        "AB2Try"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Yanesdk.dll").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(Ab2TryAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/ab2try.rs"]
mod tests;
