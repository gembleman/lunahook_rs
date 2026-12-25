use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function_strict, find_xref_reverse_checkcallop,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SLOW_SIG: &str = "66 ?? 40 87 ?? ?? 66 ?? 9F 87";

const XREF_WINDOW: usize = 0x1000;

fn is_shiftjis_lead(byte: u8) -> bool {
    matches!(byte, 0x81..=0x9f | 0xe0..=0xfc)
}

pub fn siglusold_fast_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(a2_raw) = (unsafe { context.read_stack_slot(2) }) else {
        return;
    };
    let Some(len1) = (unsafe { context.read_stack_slot(3) }) else {
        return;
    };
    let a2 = a2_raw;

    let Some(a26) = crate::engine::safe_read::u32(a2.wrapping_add(24)) else {
        return;
    };
    let Some(a27) = crate::engine::safe_read::u32(a2.wrapping_add(28)) else {
        return;
    };
    let len2 = a27.wrapping_sub(a26);
    if len1 == 0 || len2 == 0 {
        return;
    }

    if len1 == 1 {
        let Some(base) = crate::engine::safe_read::u32(a2.wrapping_add(20)) else {
            return;
        };
        let Some(data) = crate::engine::safe_read::u16((base as usize).wrapping_add(a26 as usize))
        else {
            return;
        };
        let check = (data & 0xff) as u8;
        if is_shiftjis_lead(check) {
            buffer.assign_utf16(&[data]);
        } else {
            buffer.assign_bytes(&[data as u8]);
        }
        return;
    }

    let Some(data) = crate::engine::safe_read::u32(a2.wrapping_add(20)).map(|v| v as usize) else {
        return;
    };
    let len = len1;
    if data == 0 || len == 0 {
        return;
    }
    let Some(out) = crate::engine::safe_read::bytes(data, len.min(4096)) else {
        return;
    };
    buffer.assign_bytes(&out);
}

impl HookConfig {
    pub fn siglusold_slow() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Siglusold_slow",
            hook_type: HookType::USING_CHAR,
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

    pub fn siglusold_fast() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Siglusold_fast",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: SourceEncoding::Ansi { codepage: 932 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(siglusold_fast_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SiglusOldAdapter;

impl SiglusOldAdapter {
    pub const fn name(self) -> &'static str {
        "Siglusold"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files = ["*.mfg", "*.mff", "*.mfm", "*.mfs"].map(FileEvidence::parse);
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SLOW_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(slow) =
                    find_enclosing_aligned_function_strict(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                let mut candidates = vec![HookCandidate {
                    address: slow,
                    config: HookConfig::siglusold_slow(),
                }];

                let xrefs = find_xref_reverse_checkcallop(
                    range,
                    slow,
                    slow.saturating_sub(XREF_WINDOW),
                    slow.saturating_add(XREF_WINDOW),
                    0xe8,
                );
                for xref in xrefs {
                    let Some(caller) =
                        find_enclosing_aligned_function_strict(range, xref, MAX_FUNCTION_SIZE)
                    else {
                        continue;
                    };

                    if caller == slow {
                        continue;
                    }
                    candidates.push(HookCandidate {
                        address: caller,
                        config: HookConfig::siglusold_fast(),
                    });
                }
                return DiscoveryResult::Found(candidates);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(SiglusOldAdapter);

#[cfg(test)]
#[path = "../../tests/unit/engine/siglusold.rs"]
mod tests;
