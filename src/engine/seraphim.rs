use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    find_enclosing_aligned_function, find_iat_call_or_mov, find_import_entry, main_module_base,
    reverse_find_in_range,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::HookType;
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

pub const FILE_EVIDENCE: &[&str] = &["ArchPac.Dat", "ScnPac.Dat", "Voice0.dat"];

pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

pub const GLYPH_W_MODULE: &str = "gdi32.dll";
pub const GLYPH_W_SYMBOL: &str = "GetGlyphOutlineW";

const PROLOGUE_SIG: &str = "81 ec b8 00 00 00";

const BACK_WINDOW: usize = 0x400;

impl HookConfig {
    fn seraphim2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Seraphim2",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(7))),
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

    fn seraphim_glyph_trigger() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Seraphim",
            hook_type: HookType::USING_CHAR | HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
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
    let start = return_address.saturating_sub(super::scan::MAX_FUNCTION_SIZE) & !0xf;
    let length = return_address.checked_sub(start)?.checked_add(0x10)?;
    let bytes = crate::engine::safe_read::bytes(start, length)?;
    let range = ScanRange::new(start, bytes, true)?;
    find_enclosing_aligned_function(&range, return_address, super::scan::MAX_FUNCTION_SIZE)
}

fn seraphim_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    let stack = context.hook().stack as usize;
    let Some(return_address) = crate::engine::safe_read::usize(stack) else {
        return TriggerOutcome::Miss;
    };
    let Some(address) = live_enclosing_aligned_function(return_address) else {
        return TriggerOutcome::Miss;
    };
    context.install(HookCandidate {
        address,
        config: HookConfig::seraphim_glyph_trigger(),
    });
    TriggerOutcome::Matched
}

pub fn seraphim_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        GLYPH_W_MODULE,
        GLYPH_W_SYMBOL,
        TriggerRearmPolicy::OnMiss,
        seraphim_trigger,
    )
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SeraphimAdapter;

impl SeraphimAdapter {
    pub const fn name(self) -> &'static str {
        "Seraphim"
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
        glyph: Option<usize>,
    ) -> DiscoveryResult {
        self.discover_with_exports(input, glyph, None)
    }

    pub fn discover_with_exports(
        self,
        input: &dyn ScanInput,
        glyph_a: Option<usize>,
        glyph_w: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let main_ranges = input.readable_main_ranges();
        let module_base = main_module_base(main_ranges);
        let resolve = |fun: Option<usize>| {
            let fun = fun?;
            let module_base = module_base?;
            find_import_entry(main_ranges, module_base, fun)
        };

        if let Some(ggow) = resolve(glyph_w) {
            let referenced = input
                .ranges()
                .iter()
                .filter(|r| r.executable)
                .any(|range| find_iat_call_or_mov(range, ggow, None).is_some());
            if referenced {
                return DiscoveryResult::NoMatch;
            }
        }
        let Some(slot) = resolve(glyph_a) else {
            return DiscoveryResult::NoMatch;
        };
        let prologue = BytePattern::must_parse(PROLOGUE_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(dispatch) = find_iat_call_or_mov(range, slot, None) else {
                continue;
            };

            let Some(address) = reverse_find_in_range(&prologue, range, dispatch, BACK_WINDOW)
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::seraphim2(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/seraphim.rs"]
mod tests;
