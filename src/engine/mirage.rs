use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_caller_address};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const TEXTOUT_SYMBOL: &str = "TextOutA";

pub const TEXTOUT_MODULE: &str = "gdi32.dll";

const CALLER_ALIGN_SIG: u32 = 0x9090_9090;

const CALLER_START_OFFSET: usize = 0x1000;

impl HookConfig {
    pub fn mirage() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "mirage",
            hook_type: HookType::DATA_INDIRECT.union(HookType::USING_CHAR),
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
pub struct MirageAdapter;

impl MirageAdapter {
    pub const fn name(self) -> &'static str {
        "mirage"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("anim/anm.pk"),
                FileEvidence::parse("misc/*.pk"),
                FileEvidence::parse("movie/*.mj"),
                FileEvidence::parse("sound/*.pk"),
                FileEvidence::parse("voice/voice.pk"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_export(input, None)
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        textout_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(textout) = textout_addr else {
            return DiscoveryResult::NoMatch;
        };
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(entry) = find_caller_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                textout,
                CALLER_ALIGN_SIG,
                MAX_FUNCTION_SIZE,
                CALLER_START_OFFSET,
            ) else {
                continue;
            };

            if let Some(addr) = entry.checked_add(4) {
                candidates.push(HookCandidate {
                    address: addr,
                    config: HookConfig::mirage(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/mirage.rs"]
mod tests;
