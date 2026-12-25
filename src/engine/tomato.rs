use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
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
use crate::text::TextReadOptions;

pub const TEXTOUT_SYMBOL: &str = "TextOutA";

pub const TEXTOUT_MODULE: &str = "gdi32.dll";

impl HookConfig {
    pub fn tomato() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Tomato",
            hook_type: HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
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
pub struct TomatoAdapter;

impl TomatoAdapter {
    pub const fn name(self) -> &'static str {
        "Tomato"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[FileEvidence::parse("*.kun"), FileEvidence::parse("*.arc")],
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
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(textout) = find_import_entry(main_ranges, module_base, textout) else {
            return DiscoveryResult::NoMatch;
        };
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for call_addr in find_iat_call_or_mov_all(range, textout) {
                if let Some(func_addr) =
                    find_enclosing_aligned_function(range, call_addr, MAX_FUNCTION_SIZE)
                {
                    candidates.push(HookCandidate {
                        address: func_addr,
                        config: HookConfig::tomato(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/tomato.rs"]
mod tests;
