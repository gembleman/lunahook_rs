use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const GLYPH_W_MODULE: &str = "gdi32.dll";
pub const GLYPH_W_SYMBOL: &str = "GetGlyphOutlineW";

impl HookConfig {
    pub fn rpgmxp() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "RpgmXP",
            hook_type: HookType::CODEC_UTF16
                .union(HookType::MODULE_OFFSET)
                .union(HookType::FUNCTION_OFFSET),
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esi),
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
pub struct RpgmXpAdapter;

impl RpgmXpAdapter {
    pub const fn name(self) -> &'static str {
        "RpgmXP"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*.rgssad").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        glyph_w_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(addr) = glyph_w_addr else {
            return DiscoveryResult::NoMatch;
        };
        DiscoveryResult::Found(vec![HookCandidate {
            address: addr,
            config: HookConfig::rpgmxp(),
        }])
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/rpgmxp.rs"]
mod tests;
