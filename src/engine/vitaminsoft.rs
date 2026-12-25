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

pub const TEXTOUT_SYMBOL: &str = "TextOutA";

pub const EXT_TEXT_OUT_SYMBOL: &str = "ExtTextOutA";

pub const GDI_MODULE: &str = "gdi32.dll";

impl HookConfig {
    pub fn vitaminsoft_text() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "VitaminSoft",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn vitaminsoft_indirect() -> Self {
        Self {
            hook_type: HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                ..Self::vitaminsoft_text().extraction
            },
            ..Self::vitaminsoft_text()
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VitaminSoftAdapter;

impl VitaminSoftAdapter {
    pub const fn name(self) -> &'static str {
        "VitaminSoft"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*.fpk").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_exports(input, None, None)
    }

    pub fn discover_with_exports(
        self,
        input: &dyn ScanInput,
        textout_addr: Option<usize>,
        ext_text_out_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let main_ranges = input.readable_main_ranges();
        let module_base = main_module_base(main_ranges);
        let resolve = |fun: Option<usize>| {
            let fun = fun?;
            let module_base = module_base?;
            find_import_entry(main_ranges, module_base, fun)
        };

        let mut candidates = Vec::new();
        if let Some(textout) = resolve(textout_addr) {
            for range in input.ranges().iter().filter(|r| r.executable) {
                for call_addr in find_iat_call_or_mov_all(range, textout) {
                    if let Some(func_addr) =
                        find_enclosing_aligned_function(range, call_addr, MAX_FUNCTION_SIZE)
                    {
                        candidates.push(HookCandidate {
                            address: func_addr,
                            config: HookConfig::vitaminsoft_text(),
                        });
                    }
                }
            }
        }
        if !candidates.is_empty() {
            return DiscoveryResult::Found(candidates);
        }
        if let Some(ext_text_out) = resolve(ext_text_out_addr) {
            for range in input.ranges().iter().filter(|r| r.executable) {
                for call_addr in find_iat_call_or_mov_all(range, ext_text_out) {
                    if let Some(func_addr) =
                        find_enclosing_aligned_function(range, call_addr, MAX_FUNCTION_SIZE)
                    {
                        candidates.push(HookCandidate {
                            address: func_addr,
                            config: HookConfig::vitaminsoft_indirect(),
                        });
                    }
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/vitaminsoft.rs"]
mod tests;
