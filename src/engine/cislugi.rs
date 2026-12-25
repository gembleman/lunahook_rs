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

const SIG: &str = "8B FF 55 8B EC 51 8B ?? 14 8B ?? 08 56 85 ?? 75 ?? 85 ?? 75 ?? 39 ?? 0C 75 ?? 33 C0 EB ?? 85 ?? 74 ?? 8B ?? 0C 85 ?? 74 ?? 85 ?? 75 ??";

impl HookConfig {
    pub fn cislugi() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CisLugI",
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

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CisLugIAdapter;

impl CisLugIAdapter {
    pub const fn name(self) -> &'static str {
        "CisLugI"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("chara.rvk5"),
                FileEvidence::parse("back.rvk5"),
                FileEvidence::parse("bgm.rvk5"),
                FileEvidence::parse("container*.rvk5"),
                FileEvidence::parse("script/*.rvk5"),
                FileEvidence::parse("Sgr/*.rvk5"),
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
                        config: HookConfig::cislugi(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(CisLugIAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/cislugi.rs"]
mod tests;
