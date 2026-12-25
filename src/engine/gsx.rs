use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    CALLER_SEARCH_SIZE, MAX_FUNCTION_SIZE, MEMORY_PADDING_OFFSET, find_caller_address,
    find_enclosing_aligned_function, find_funcstart, find_iat_call_or_mov, find_import_entry,
    find_xref_reverse_check_call_op, main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

pub const EVIDENCE: &str = "Game Script eXecuter";

pub const GCHARWIDTH_SYMBOL: &str = "GetCharWidth32W";
pub const GCHARWIDTH_MODULE: &str = "gdi32.dll";

const CALLER_SIG: u32 = 0x00ec_8b55;

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}

impl HookConfig {
    pub fn gsx_char() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GSX",
            hook_type: HookType::USING_CHAR
                .union(HookType::CODEC_UTF16)
                .union(HookType::DATA_INDIRECT),
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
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

    pub fn gsx2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GSX",
            hook_type: HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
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
            text_fun: Some(gsx2_text_fun),
            line_separator: &[],
        }
    }
}

pub fn gsx2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    {
        let slot3 = unsafe { context.read_stack_slot(3) }.unwrap_or(0);
        let unit = probe_read_word(slot3)
            .unwrap_or_else(|| unsafe { context.read_stack_slot(4) }.unwrap_or(0) as u16);
        buffer.assign_bytes(&[unit as u8, (unit >> 8) as u8]);
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = (context, _hp, buffer, _split);
    }
}

#[cfg(target_arch = "x86")]
fn probe_read_word(addr: usize) -> Option<u16> {
    let range = crate::discovery::readable_range(addr, 4).ok()?;
    let bytes = range.read().ok()?;
    if bytes.len() >= 2 {
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    } else {
        None
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GsxAdapter;

impl GsxAdapter {
    pub const fn name(self) -> &'static str {
        "GSX"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::ResourceStr(EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        gcharwidth: Option<usize>,
        glyph: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        super::config::first_success(vec![
            Box::new(move || self.insert_gsx1(input, gcharwidth))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || self.insert_gsx2(input, glyph))
                as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }

    fn insert_gsx1(&self, input: &dyn ScanInput, gcharwidth: Option<usize>) -> DiscoveryResult {
        let Some(gcharwidth) = gcharwidth else {
            return DiscoveryResult::NoMatch;
        };
        for range in executable_ranges(input) {
            if let Some(address) = find_caller_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                gcharwidth,
                CALLER_SIG,
                CALLER_SEARCH_SIZE,
                MEMORY_PADDING_OFFSET,
            ) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::gsx_char(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn insert_gsx2(&self, input: &dyn ScanInput, glyph: Option<usize>) -> DiscoveryResult {
        let Some(glyph) = glyph else {
            return DiscoveryResult::NoMatch;
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(slot) = find_import_entry(main_ranges, module_base, glyph) else {
            return DiscoveryResult::NoMatch;
        };
        for range in executable_ranges(input) {
            let mov_match = find_iat_call_or_mov(range, slot, Some(0x11));
            let Some(addr) = mov_match.or_else(|| find_iat_call_or_mov(range, slot, None)) else {
                continue;
            };

            let Some(first) = find_funcstart(range, addr, 0x100)
                .or_else(|| find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE))
            else {
                continue;
            };

            let xrefs: Vec<usize> = executable_ranges(input)
                .flat_map(|r| find_xref_reverse_check_call_op(r, first, 0xe8))
                .collect();
            if xrefs.len() != 2 {
                continue;
            }
            let second = xrefs[1];
            let Some(second_range) = executable_ranges(input)
                .find(|r| second >= r.base && second < r.base.saturating_add(r.bytes.len()))
            else {
                continue;
            };

            let Some(address) = find_funcstart(second_range, second, 0x180).or_else(|| {
                find_enclosing_aligned_function(second_range, second, MAX_FUNCTION_SIZE)
            }) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::gsx2(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/gsx.rs"]
mod tests;
