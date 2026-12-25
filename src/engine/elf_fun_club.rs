use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
};
use super::process_basename;
use super::scan::{
    find_iat_call_or_mov_all, find_import_entry, main_module_base, reverse_find_in_range,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

pub const TEXTOUT_MODULE: &str = "gdi32.dll";
pub const TEXTOUT_SYMBOL: &str = "TextOutA";

const TAIL: &str = "?? CC CC CC";

const BACK: usize = 0x100;

pub fn elf_fun_club_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let flag = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    *split = Some(usize::from(flag > 8));

    let ch = unsafe { context.read_stack_slot(3) }.unwrap_or(0) as u16;
    buffer.assign_bytes(&ch.to_le_bytes());
}

impl HookConfig {
    pub fn elf_fun_club() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ElfFunClubFinal",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_CHAR,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(elf_fun_club_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ElfFunClubFinalAdapter;

impl ElfFunClubFinalAdapter {
    pub const fn name(self) -> &'static str {
        "ElfFunClubFinal"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::custom(|_| false), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn detect_with_scan(self, input: &dyn ScanInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let matches = input
            .process_name()
            .is_some_and(|name| process_basename(name).eq_ignore_ascii_case("fanclub.exe"));
        if matches {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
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
        let Some(textout_slot) = find_import_entry(main_ranges, module_base, textout) else {
            return DiscoveryResult::NoMatch;
        };
        let tail = BytePattern::must_parse(TAIL);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for dispatch in find_iat_call_or_mov_all(range, textout_slot) {
                let Some(matched) = reverse_find_in_range(&tail, range, dispatch, BACK) else {
                    continue;
                };
                let Some(address) = matched.checked_add(4) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address,
                    config: HookConfig::elf_fun_club(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/elf_fun_club.rs"]
mod tests;
