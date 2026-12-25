use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{find_call_or_jmp_rel, find_funcstart, find_jump_address};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const TEXTOUT_MODULE: &str = "gdi32.dll";
pub const TEXTOUT_SYMBOL: &str = "TextOutA";

pub const FILE_EVIDENCE: &[&str] = &["*.BIN", "DATA\\*.ENV", "DATA\\*.WBP"];

const FUNCSTART_RANGE: usize = 0x200;

impl HookConfig {
    pub fn willold() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Willold",
            hook_type: HookType::USING_CHAR | HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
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
pub struct WilloldAdapter;

impl WilloldAdapter {
    pub const fn name(self) -> &'static str {
        "Willold"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check(&CheckBy::FileAll(FILE_EVIDENCE), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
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
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(jump) = find_jump_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                textout,
                0,
                range.bytes.len(),
            ) else {
                continue;
            };

            let Some(call) = find_call_or_jmp_rel(range, Architecture::X86, jump, false) else {
                continue;
            };
            let Some(address) = find_funcstart(range, call, FUNCSTART_RANGE) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::willold(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/willold.rs"]
mod tests;
