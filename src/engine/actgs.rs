use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_funcstart;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_filter_bytes};
use crate::params::{HookParam, HookType};

const SIG: &str = "0F BE D0 83 FA 20 74 ?? 83 FA 09 75 ??";

pub fn actgs_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    all_ascii_filter_bytes(buffer);
}

impl HookConfig {
    pub fn actgs() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ACTGS",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(actgs_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ActgsAdapter;

impl ActgsAdapter {
    pub const fn name(self) -> &'static str {
        "ACTGS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        DetectionResult::NoMatch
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
                    .and_then(|a| find_funcstart(range, a, 0x100))
                {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::actgs(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(ActgsAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/actgs.rs"]
mod tests;
