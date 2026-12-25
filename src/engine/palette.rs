use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub fn palette_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    all_ascii_filter_bytes(buffer);
}

const SIG: &str = "8B ?? 8B ?? 14 03 ?? 3B ?? 76 ?? 83 ?? 10 72 ?? 8B ?? 8B ?? 24 14 ?? 2B ?? ?? ?? 8B ?? E8 ?? ?? ?? ?? ?? ?? ?? C2 08 00";

impl HookConfig {
    pub fn palette() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Palette",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(palette_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PaletteAdapter;

impl PaletteAdapter {
    pub const fn name(self) -> &'static str {
        "Palette"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("data\\*.pak").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) =
                    find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: function,
                    config: HookConfig::palette(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(PaletteAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/palette.rs"]
mod tests;
