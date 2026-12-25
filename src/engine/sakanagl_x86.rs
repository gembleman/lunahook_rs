use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{Architecture, DetectionInput, DetectionResult, EngineAdapter, ScanInput};
use crate::discovery::BytePattern;
use crate::params::HookType;

const MODULE: &str = "sakanagl.dll";

const SIGNATURE: &str = "89 01 33 c9 85 db";

impl HookConfig {
    pub const fn sakanagl_x86() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "sakanagldll",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_OVERWRITE),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SakanaglX86Adapter;

impl EngineAdapter for SakanaglX86Adapter {
    type Candidate = HookCandidate;

    fn name(&self) -> &'static str {
        "sakanagldll"
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        DetectionResult::NoMatch
    }

    fn detect_with_scan(&self, input: &dyn ScanInput) -> Option<DetectionResult> {
        super::require_arch!(input, Architecture::X86, DetectionResult, option);
        input.has_module(MODULE).then_some(DetectionResult::Match)
    }

    fn discover(&self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pattern = BytePattern::must_parse(SIGNATURE);
        let address = input
            .ranges()
            .iter()
            .filter(|range| range.is_module(MODULE))
            .find_map(|range| range.base.checked_add(pattern.find(&range.bytes)?));
        match address {
            Some(address) => DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::sakanagl_x86(),
            }]),
            None => DiscoveryResult::NoMatch,
        }
    }

    fn is_engine_certain(&self) -> bool {
        false
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/sakanagl_x86.rs"]
mod tests;
