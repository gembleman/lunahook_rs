use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    find_enclosing_aligned_function, find_iat_call_or_mov_all, find_import_entry,
    find_xref_reverse_checkcallop, main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::params::HookType;

pub const EXT_TEXT_OUT_SYMBOL: &str = "ExtTextOutA";

pub const EXT_TEXT_OUT_MODULE: &str = "gdi32.dll";

impl HookConfig {
    pub fn a98sys() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "A98SYS",
            hook_type: HookType::USING_STRING
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW)
                .union(HookType::EMBED_DYNA_SJIS),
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
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct A98SysAdapter;

impl A98SysAdapter {
    pub const fn name(self) -> &'static str {
        "A98SYS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("A98SYS.PAK").matches_any(input) {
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
        ext_text_out_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(ext_text_out) = ext_text_out_addr else {
            return DiscoveryResult::NoMatch;
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(ext_text_out_slot) = find_import_entry(main_ranges, module_base, ext_text_out)
        else {
            return DiscoveryResult::NoMatch;
        };

        let mut sites = Vec::new();
        let mut resolved = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            let callers = find_iat_call_or_mov_all(range, ext_text_out_slot);
            for call_addr in callers {
                if let Some(func_addr) = find_enclosing_aligned_function(
                    range,
                    call_addr,
                    super::scan::MAX_FUNCTION_SIZE,
                ) {
                    resolved.push((range, func_addr));
                }
                sites.push(call_addr);
            }
        }
        if sites.len() != 2 {
            return DiscoveryResult::NoMatch;
        }
        if resolved.len() != 2 {
            return DiscoveryResult::NoMatch;
        }

        let mut candidates = Vec::new();
        for (range, func_addr) in resolved.into_iter().skip(1) {
            let range_end = range.base.checked_add(range.bytes.len()).unwrap_or(0);
            let xrefs =
                find_xref_reverse_checkcallop(range, func_addr, range.base, range_end, 0xe8);
            let Some(&xref) = xrefs.first() else {
                continue;
            };
            let Some(hook_addr) =
                find_enclosing_aligned_function(range, xref, super::scan::MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            candidates.push(HookCandidate {
                address: hook_addr,
                config: HookConfig::a98sys(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/a98sys.rs"]
mod tests;
