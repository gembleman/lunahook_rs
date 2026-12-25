use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_iat_call_or_mov_all,
    find_import_entry, main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::params::HookType;

pub const TEXT_EXTENT_SYMBOL: &str = "GetTextExtentPoint32A";

pub const TEXT_EXTENT_MODULE: &str = "gdi32.dll";

impl HookConfig {
    pub fn xbangbang() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Xbangbang",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XbangbangAdapter;

impl XbangbangAdapter {
    pub const fn name(self) -> &'static str {
        "Xbangbang"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("fastdata.arc").matches_any(input) {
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
        text_extent_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(text_extent) = text_extent_addr else {
            return DiscoveryResult::NoMatch;
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(text_extent) = find_import_entry(main_ranges, module_base, text_extent) else {
            return DiscoveryResult::NoMatch;
        };
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for call_addr in find_iat_call_or_mov_all(range, text_extent) {
                if let Some(func_addr) =
                    find_enclosing_aligned_function(range, call_addr, MAX_FUNCTION_SIZE)
                {
                    candidates.push(HookCandidate {
                        address: func_addr,
                        config: HookConfig::xbangbang(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/xbangbang.rs"]
mod tests;
