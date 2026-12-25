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
use crate::text::TextReadOptions;

const SIG: &str =
    "8A 01 33 F6 3C 81 57 89 74 24 ?? 89 74 24 ?? 72 ?? 3C 83 77 ?? 25 FF 00 00 00 33 D2 8A 51 01";

impl HookConfig {
    pub fn anos() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ANOS",
            hook_type: HookType::USING_CHAR | HookType::DATA_INDIRECT,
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
pub struct AnosAdapter;

impl AnosAdapter {
    pub const fn name(self) -> &'static str {
        "ANOS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("anos.dat"),
                FileEvidence::parse("MOVIE/*.AVI"),
                FileEvidence::parse("MP3/*.MP3"),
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
                    .and_then(|a| find_enclosing_aligned_function(range, a, 0x20))
                {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::anos(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(AnosAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/anos.rs"]
mod tests;
