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

const SIG_1: &str = "CC 83 EC 10 8B 44 24 14 53 56 50 8B D9";
const SIG_2: &str = "C7 45 DC 00 00 00 00 EB 09 8B 45 DC 83 C0 01 89 45 DC";
const SIG_3: &str = "CC 8B 44 24 04 83 EC 14 55 56 57 8B F9";

fn config_for(name: &'static str, slot: usize) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name,
        hook_type: HookType::CODEC_UTF16
            .union(HookType::USING_STRING)
            .union(HookType::NO_CONTEXT),
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot))),
            SourceEncoding::Utf16,
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OverflowAdapter;

impl OverflowAdapter {
    pub const fn name(self) -> &'static str {
        "Overflow"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(input, &[FileEvidence::parse("Packs/*.GPK")]) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        for (sig, name, slot, plus_one) in [
            (SIG_1, "SekaiProject1", 1usize, true),
            (SIG_2, "SekaiProject2", 21usize, false),
            (SIG_3, "SekaiProject3", 1usize, true),
        ] {
            let config = config_for(name, slot);
            let pat = BytePattern::must_parse(sig);
            for range in input.ranges().iter().filter(|r| r.executable) {
                for offset in pat.scan(&range.bytes) {
                    let Some(addr) = range.base.checked_add(offset) else {
                        continue;
                    };
                    let address = if plus_one { addr.wrapping_add(1) } else { addr };
                    candidates.push(HookCandidate { address, config });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(OverflowAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/overflow.rs"]
mod tests;
