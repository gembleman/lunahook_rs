use super::check::FileEvidence;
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

const SIG: &str = "55 8B EC 81 C4 C4 FD FF FF B8 ?? ?? ?? ?? 53 56 57 8B 5D 08";

const LOVEMILF_SIG: &str = "55 8B EC 83 E4 F8 83 EC ?? 56 8B F1 8B 06 8B 90 ?? ?? ?? ?? C7 44 ?? ?? F1 00 00 00 FF D2 8B 4D 14 51 8B 4D 10 8D 54 ?? ?? 52 8B 55 0C 51 8B 4D 08 52 89 44 ?? ?? 8B 06";

impl HookConfig {
    pub fn nekopack() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NekoPack",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn lovemilf() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "LOVEMILF",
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
pub struct NekopackAdapter;

impl NekopackAdapter {
    pub const fn name(self) -> &'static str {
        "NekoPack"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*.dat").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn strategy_nekopack(input: &dyn ScanInput) -> DiscoveryResult {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };

                if range.bytes.get(offset) != Some(&0x55) {
                    continue;
                }
                candidates.push(HookCandidate {
                    address: addr,
                    config: HookConfig::nekopack(),
                });
            }
        }
        candidates_to_result(candidates)
    }

    fn strategy_lovemilf(input: &dyn ScanInput) -> DiscoveryResult {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(LOVEMILF_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::lovemilf(),
                    });
                }
            }
        }
        candidates_to_result(candidates)
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        super::config::first_success(vec![
            Box::new(move || Self::strategy_nekopack(input))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || Self::strategy_lovemilf(input))
                as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn candidates_to_result(candidates: Vec<HookCandidate>) -> DiscoveryResult {
    DiscoveryResult::from_candidates(candidates)
}

super::impl_engine_adapter!(NekopackAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/nekopack.rs"]
mod tests;
