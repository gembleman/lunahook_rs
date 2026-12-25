use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SIG: &str = concat!(
    "56 8B F1 8B 4E 64 85 C9 0F 84 ?? ?? ?? ?? 8B 44 24 10 8B 56 40 53 55 57 ",
    "8B 7C 24 18 8B 5C 24 14 50 8B 46 4C 52 8A 56 44"
);

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

impl HookConfig {
    pub fn teanam() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TEANAM",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TeanamAdapter;

impl TeanamAdapter {
    pub const fn name(self) -> &'static str {
        "TEANAM"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::StringFileInfo("TEANAM")
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(addr) = pat
                .find(&range.bytes)
                .and_then(|offset| range.base.checked_add(offset))
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::teanam(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(TeanamAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/teanam.rs"]
mod tests;
