use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_iat_call_or_mov, find_import_entry,
    find_xref_reverse_checkcallop, main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

pub const GLYPH_MODULE: &str = "gdi32.dll";

impl HookConfig {
    pub fn stronger() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Stronger",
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
pub struct StrongerAdapter;

impl StrongerAdapter {
    pub const fn name(self) -> &'static str {
        "Stronger"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("data/sinario/*.spt").matches_any(input) {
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
        glyph_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(glyph) = glyph_addr else {
            return DiscoveryResult::NoMatch;
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(glyph) = find_import_entry(main_ranges, module_base, glyph) else {
            return DiscoveryResult::NoMatch;
        };
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(disp) = find_iat_call_or_mov(range, glyph, Some(0x3d)) else {
                continue;
            };
            let Some(func) = find_enclosing_aligned_function(range, disp, MAX_FUNCTION_SIZE) else {
                continue;
            };
            let range_end = range.base.checked_add(range.bytes.len()).unwrap_or(0);
            let xrefs = find_xref_reverse_checkcallop(range, func, range.base, range_end, 0xe8);

            let Some(&xref) = xrefs.first() else {
                continue;
            };
            if xrefs.len() != 1 {
                continue;
            }
            let Some(hook_addr) = find_enclosing_aligned_function(range, xref, MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            candidates.push(HookCandidate {
                address: hook_addr,
                config: HookConfig::stronger(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/stronger.rs"]
mod tests;
