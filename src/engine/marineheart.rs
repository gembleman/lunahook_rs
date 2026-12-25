use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::process_basename;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    EngineAdapter, ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const SIG: &str = "51 6A 01 6A 03 6A 00 6A 00 68 80 00 00 00 6A 00 6A 00 6A 00 68 90 01 00 00 6A 00 6A 00 6A 00 8B 46 04 50 E8";

const ADDR_OFFSET: i64 = -0x66;

impl HookConfig {
    pub fn marineheart() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "MarineHeart",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MarineHeartAdapter;

impl MarineHeartAdapter {
    pub const fn name(self) -> &'static str {
        "MarineHeart"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if crate::engine::check::FileEvidence::parse("SaiSys.exe").matches_any(input) {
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
                let Some(mut addr) = range.base.checked_add(offset) else {
                    continue;
                };
                addr = addr.wrapping_add_signed(ADDR_OFFSET as isize);

                let Some(idx) = addr.checked_sub(range.base) else {
                    continue;
                };
                if range.bytes.get(idx) != Some(&0x55) {
                    continue;
                }
                candidates.push(HookCandidate {
                    address: addr,
                    config: HookConfig::marineheart(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

impl EngineAdapter for MarineHeartAdapter {
    type Candidate = HookCandidate;

    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn discover(&self, input: &dyn ScanInput) -> DiscoveryResult {
        (*self).discover(input)
    }

    fn detect_with_scan(&self, input: &dyn ScanInput) -> Option<DetectionResult> {
        super::require_arch!(input, Architecture::X86, DetectionResult, option);
        let process = input.process_name()?;
        if process_basename(process).contains("SAISYS") {
            Some(DetectionResult::Match)
        } else {
            None
        }
    }

    fn is_engine_certain(&self) -> bool {
        (*self).is_engine_certain()
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/marineheart.rs"]
mod tests;
