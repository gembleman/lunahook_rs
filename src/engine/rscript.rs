use super::check::{CheckBy, check, resource_contains};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RScriptAdapter;

impl RScriptAdapter {
    pub const fn name(self) -> &'static str {
        "RScript"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files = check(
            &CheckBy::FileAll(&["grpe\\*.lim", "grps\\*.lim", "grpo\\*.lim", "scr\\*.gsc"]),
            input,
        );
        if files && resource_contains(input, "RScript") {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(RScriptAdapter, certain = false);

#[cfg(test)]
#[path = "../../tests/unit/engine/rscript.rs"]
mod tests;
