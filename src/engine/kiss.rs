use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SIG: &str =
    "C1 E9 02 F3 A5 8B CA 55 83 E1 03 F3 A4 8D 4C 24 18 E8 ?? ?? ?? ?? 8B 0D ?? ?? ?? ??";

impl HookConfig {
    pub fn kiss() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "KISS",
            hook_type: HookType::USING_STRING
                .union(HookType::NO_CONTEXT)
                .union(HookType::EMBED_DYNA_SJIS)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Esi),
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
pub struct KissAdapter;

impl KissAdapter {
    pub const fn name(self) -> &'static str {
        "KISS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("GameData\\script.ysb").matches_any(input) {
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
                        config: HookConfig::kiss(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(KissAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/kiss.rs"]
mod tests;
