use super::check::{FileEvidence, check_file_any};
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

const SIG: &str = "F7 D8 1B C0 25 58 02 00 00 05 90 01 00 00";

impl HookConfig {
    pub fn anisetta() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Anisetta",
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
pub struct AnisettaAdapter;

impl AnisettaAdapter {
    pub const fn name(self) -> &'static str {
        "Anisetta"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_any(
            input,
            &[FileEvidence::parse("*.pd"), FileEvidence::parse("*.pb")],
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
                    .and_then(|a| find_enclosing_aligned_function(range, a, 0x100))
                {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::anisetta(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(AnisettaAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/anisetta.rs"]
mod tests;
