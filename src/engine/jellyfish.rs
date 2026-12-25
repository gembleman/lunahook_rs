use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{find_enclosing_aligned_function, find_funcstart};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_char_replacer_bytes, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_ansi;
use crate::text::TextReadOptions;

const SIG_1: &str = "8A ?? 01 80 ?? 6E 75 ??";
const SIG_2: &str = "68 B0 04 00 00 68 40 06 00 00";
const SIG_3: &str = "03 D0 81 FA E0 01 00 00 0F 8F ?? ?? ?? ??";

fn stack_slot(context: &HookContext, index: usize) -> usize {
    let value = unsafe { *context.stack.add(index) };
    #[cfg(target_arch = "x86")]
    {
        value
    }
    #[cfg(target_arch = "x86_64")]
    {
        (value as u32) as usize
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        value
    }
}

pub fn jellyfish_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    if buffer.len() == 2 {
        buffer.clear();
        return;
    }
    string_char_replacer_bytes(buffer, b"\\n", b'\n');
    string_char_replacer_bytes(buffer, b"\\N", b'\n');
    string_filter_bytes(buffer, &[0x81, 0xa4]);
    string_filter_bytes(buffer, &[0x81, 0x40]);
    let replaced = re_sub_ansi(buffer.as_bytes(), hp, r"\\[0-7a-zA-Z]+", None);
    buffer.assign_bytes(&replaced);
}

pub fn jellyfish2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let a3 = stack_slot(context, 3);
    if a3 == 3 {
        return;
    }
    let a1 = stack_slot(context, 1);
    if a1 == 0 {
        return;
    }
    let Some(bytes) = crate::engine::safe_read::bytes(a1, 2) else {
        return;
    };
    let [lo, hi] = [bytes[0], bytes[1]];
    buffer.assign_bytes(&[lo, hi]);
    *split = Some((a3 != 0) as usize);
}

impl HookConfig {
    pub fn jellyfish() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Jellyfish",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(jellyfish_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn jellyfish2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Jellyfish",
            hook_type: HookType::USING_CHAR.union(HookType::CODEC_UTF16),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(jellyfish2_text_fun),
            line_separator: &[],
        }
    }

    pub fn jellyfish3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Jellyfish3",
            hook_type: HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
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

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JellyfishAdapter;

impl JellyfishAdapter {
    pub const fn name(self) -> &'static str {
        "Jellyfish"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();

        let pat1 = BytePattern::must_parse(SIG_1);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat1.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(func) = find_enclosing_aligned_function(range, addr, 0x1000) {
                    candidates.push(HookCandidate {
                        address: func,
                        config: HookConfig::jellyfish(),
                    });
                }
            }
        }

        let mut counts: Vec<(usize, usize)> = Vec::new();
        let pat2 = BytePattern::must_parse(SIG_2);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat2.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(func) = find_funcstart(range, addr, 0x100) else {
                    continue;
                };
                match counts.iter_mut().find(|(f, _)| *f == func) {
                    Some((_, count)) => *count += 1,
                    None => counts.push((func, 1)),
                }
            }
        }

        let mut max_count = 0usize;
        let mut max_func = None;
        for (func, count) in &counts {
            if *count >= max_count {
                max_count = *count;
                max_func = Some(*func);
            }
        }
        if let Some(func) = max_func
            && max_count > 0
        {
            candidates.push(HookCandidate {
                address: func,
                config: HookConfig::jellyfish2(),
            });
        }

        let pat3 = BytePattern::must_parse(SIG_3);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat3.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(func) = find_enclosing_aligned_function(range, addr, 0x800) {
                    candidates.push(HookCandidate {
                        address: func,
                        config: HookConfig::jellyfish3(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(JellyfishAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/jellyfish.rs"]
mod tests;
