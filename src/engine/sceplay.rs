use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::HookType;
use crate::text::TextReadOptions;

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SceplayAdapter;

impl SceplayAdapter {
    pub const fn name(self) -> &'static str {
        "Sceplay"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::ResourceStr("Sceplay"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

impl HookConfig {
    fn sceplay() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Sceplay",
            hook_type: HookType::USING_CHAR | HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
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

fn live_enclosing_aligned_function(return_address: usize) -> Option<usize> {
    let start = return_address.saturating_sub(MAX_FUNCTION_SIZE) & !0xf;
    let length = return_address.checked_sub(start)?.checked_add(0x10)?;
    let bytes = crate::engine::safe_read::bytes(start, length)?;
    let range = ScanRange::new(start, bytes, true)?;
    find_enclosing_aligned_function(&range, return_address, MAX_FUNCTION_SIZE)
}

fn sceplay_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    let stack = context.hook().stack as usize;
    let Some(return_address) = crate::engine::safe_read::usize(stack) else {
        return TriggerOutcome::Miss;
    };
    let Some(address) = live_enclosing_aligned_function(return_address) else {
        return TriggerOutcome::Miss;
    };
    context.install(HookCandidate {
        address,
        config: HookConfig::sceplay(),
    });
    TriggerOutcome::Matched
}

pub fn sceplay_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        GLYPH_MODULE,
        GLYPH_SYMBOL,
        TriggerRearmPolicy::Never,
        sceplay_trigger,
    )
}

#[cfg(test)]
#[path = "../../tests/unit/engine/sceplay.rs"]
mod tests;
