use super::check::{FileEvidence, check_file_all};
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

const SIG: &str = "83 EC 10 8B 44 24 24 3D 20 80 00 00 C7 04 24 E0 E0 E0 00 C7 44 24 04 E0 E0 E0 20 C7 44 24 08 E0 E0 E0 40 C7 44 24 0C E0 E0 E0 80";

impl HookConfig {
    pub fn interlude() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Interlude",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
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
pub struct InterludeAdapter;

impl InterludeAdapter {
    pub const fn name(self) -> &'static str {
        "Interlude"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("script.pak"),
                FileEvidence::parse("system.pak"),
                FileEvidence::parse("title.pak"),
            ],
        ) {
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
                        config: HookConfig::interlude(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(InterludeAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/interlude.rs"]
mod tests;
