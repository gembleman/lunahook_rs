use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{CALLER_SEARCH_SIZE, MEMORY_PADDING_OFFSET, find_caller_address_after_int3};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const GLYPH_W_MODULE: &str = "gdi32.dll";
pub const GLYPH_W_SYMBOL: &str = "GetGlyphOutlineW";

impl HookConfig {
    pub fn silkyssakura() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Silkyssakura",
            hook_type: HookType::USING_CHAR | HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SilkyssakuraAdapter;

impl SilkyssakuraAdapter {
    pub const fn name(self) -> &'static str {
        "Silkyssakura"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("pak\\data001.pak").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        glyph_w: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(target) = glyph_w else {
            return DiscoveryResult::NoMatch;
        };
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(caller_addr) = find_caller_address_after_int3(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                target,
                CALLER_SEARCH_SIZE,
                MEMORY_PADDING_OFFSET,
            ) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: caller_addr,
                    config: HookConfig::silkyssakura(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/silkyssakura.rs"]
mod tests;
