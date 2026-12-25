use super::check::{FileEvidence, check_file_all};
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

const SIG: &str = "41 83 C0 20 81 F9 C8 00 00 00 7C";

impl HookConfig {
    pub fn jukujojidai() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "jukujojidai",
            hook_type: HookType::DATA_INDIRECT | HookType::CODEC_UTF16,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf16,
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
pub struct JukujojidaiAdapter;

impl JukujojidaiAdapter {
    pub const fn name(self) -> &'static str {
        "jukujojidai"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("adv"),
                FileEvidence::parse("bg"),
                FileEvidence::parse("bgm"),
                FileEvidence::parse("ch"),
                FileEvidence::parse("ev"),
                FileEvidence::parse("se"),
                FileEvidence::parse("system"),
                FileEvidence::parse("voice"),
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
                if let Some(addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|a| find_enclosing_aligned_function(range, a, 0x1000))
                {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::jukujojidai(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(JukujojidaiAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/jukujojidai.rs"]
mod tests;
