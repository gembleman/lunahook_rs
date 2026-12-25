use super::check::resource_contains;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SolfasysAdapter;

impl SolfasysAdapter {
    pub const fn name(self) -> &'static str {
        "solfasys"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if resource_contains(input, "Solfa Novel System")
            || resource_contains(input, "Solfa Standard Novel System")
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(SolfasysAdapter, certain = false);

#[cfg(test)]
#[path = "../../tests/unit/engine/solfasys.rs"]
mod tests;
