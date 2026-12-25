use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    CALLER_SEARCH_SIZE, MAX_FUNCTION_SIZE, MEMORY_PADDING_OFFSET, find_enclosing_aligned_function,
    find_multi_caller_address,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::protocol::TEXT_BUFFER_SIZE;
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

const XX: u8 = 0x11;

pub const EVIDENCE: &[&str] = &["data*.arc", "stream*.arc"];

pub const TEXTOUT_SYMBOL: &str = "TextOutA";
pub const TEXTOUT_MODULE: &str = "gdi32.dll";

const MAJIRO_SIGS: [u32; 3] = [0xec81, 0x83ec8b55, 0x5348ec83];

const MAJIRO3_SIGNATURE: &[u8] = &[0x8b, 0x08, 0x0f, 0xbf, 0x19, 0x83, 0xc1, 0x02];

const MAJIRO4_SIGNATURE: &[u8] = &[
    0x83, 0xe2, 0x03, 0x03, 0xc2, 0xc1, 0xf8, 0x02, 0x81, 0xf9, 0x00, 0x01, 0x00, 0x00,
];

const MAJIRO3_HOOK_SIGNATURE: &[u8] = &[
    0xc1, 0xe9, 0x02, 0xf3, 0xa5, 0x8b, 0xca, 0x8d, 0x95, XX, XX, XX, XX,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("Majiro signature is a non-empty pattern")
}

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}

fn read_cstr(ptr: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(ptr, TEXT_BUFFER_SIZE)
}

fn majiro_old_font_split(ptr: usize) -> usize {
    let a10 = crate::engine::safe_read::u32(ptr.wrapping_add(40)).unwrap_or(0);
    let a18 = crate::engine::safe_read::u32(ptr.wrapping_add(72)).unwrap_or(0);
    ((a10 & 0xff) | ((a18 >> 1) & 0xffffff00)) as usize
}

fn majiro_new_font_split(ptr: usize) -> usize {
    let a12 = crate::engine::safe_read::u32(ptr.wrapping_add(48)).unwrap_or(0);
    let a16 = crate::engine::safe_read::u32(ptr.wrapping_add(64)).unwrap_or(0);
    ((a12 & 0xff) | (a16 & 0xffffff00)) as usize
}

fn stack_arg(stack: *const usize, index: usize) -> usize {
    #[cfg(target_arch = "x86")]
    {
        crate::engine::safe_read::u32((stack as usize).wrapping_add(index * 4)).unwrap_or(0)
            as usize
    }
    #[cfg(target_arch = "x86_64")]
    {
        crate::engine::safe_read::usize((stack as usize).wrapping_add(index * 8)).unwrap_or(0)
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = (stack, index);
        0
    }
}

pub fn majiro_old_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let arg3 = stack_arg(context.stack, 3);
    if arg3 == 0 {
        return;
    }
    buffer.assign_bytes(&read_cstr(arg3));

    let arg1 = stack_arg(context.stack, 1);
    if arg1 != 0 {
        *split = Some(majiro_old_font_split(arg1));
    }
}

pub fn majiro_new_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let arg3 = stack_arg(context.stack, 3);
    if arg3 == 0 {
        return;
    }
    buffer.assign_bytes(&read_cstr(arg3));
    let arg4 = stack_arg(context.stack, 4);
    if arg4 != 0 {
        *split = Some(majiro_new_font_split(arg4));
    } else {
        let v =
            crate::engine::safe_read::u32((context.stack as usize).wrapping_add(0x5c)).unwrap_or(0);
        *split = Some(v as usize);
    }
}

#[cfg(target_arch = "x86")]
fn majiro3_reg(context: &HookContext) -> usize {
    context.ecx
}
#[cfg(not(target_arch = "x86"))]
fn majiro3_reg(context: &HookContext) -> usize {
    stack_arg(context.stack, 0)
}

pub fn majiro3_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let text = read_cstr(majiro3_reg(context));
    buffer.assign_bytes(&text);
    let first_two = [
        text.first().copied().unwrap_or(0),
        text.get(1).copied().unwrap_or(0),
    ];
    *split = Some(if first_two == [0x81, 0x79] { 0 } else { 1 });
}

impl HookConfig {
    pub fn majiro_old() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Majiro",
            hook_type: HookType::empty(),
            extraction: ExtractionSpec {
                source: ExtractionSource::BaseOffset(0),
                encoding: SourceEncoding::Ansi { codepage: 0 },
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
            text_fun: Some(majiro_old_text_fun),
            line_separator: &[],
        }
    }

    pub fn majiro_new() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Majiro2",
            hook_type: HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::BaseOffset(0),
                encoding: SourceEncoding::Ansi { codepage: 0 },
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
            text_fun: Some(majiro_new_text_fun),
            line_separator: &[],
        }
    }

    pub fn majiro3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "majiro3",
            hook_type: HookType::USING_STRING.union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(majiro3_text_fun),
            line_separator: &[],
        }
    }

    pub fn majiro4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "majiro4",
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

    pub fn majiro_3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Majiro3",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Esi),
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
pub struct MajiroAdapter;

impl MajiroAdapter {
    pub const fn name(self) -> &'static str {
        "Majiro"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_full(self, input: &dyn ScanInput, textout: Option<usize>) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        super::config::run_all_strategies(IntoIterator::into_iter(vec![
            Box::new(move || self.insert_majiro_hook(input, textout))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || self.insert_majiro_hook3x(input))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || self.insert_majiro2_hookx(input))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || self.insert_majiro3_hook(input))
                as Box<dyn FnOnce() -> DiscoveryResult>,
        ]))
    }

    fn insert_majiro_hook(&self, input: &dyn ScanInput, textout: Option<usize>) -> DiscoveryResult {
        let Some(textout) = textout else {
            return DiscoveryResult::NoMatch;
        };
        for range in executable_ranges(input) {
            let Some(addr) = find_multi_caller_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                textout,
                &MAJIRO_SIGS,
                CALLER_SEARCH_SIZE,
                MEMORY_PADDING_OFFSET,
            ) else {
                continue;
            };

            let new_majiro = range.bytes[addr - range.base] == 0x55;
            let config = if new_majiro {
                HookConfig::majiro_new()
            } else {
                HookConfig::majiro_old()
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config,
            }]);
        }
        DiscoveryResult::NoMatch
    }

    fn insert_majiro_hook3x(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(MAJIRO3_SIGNATURE);
        for range in executable_ranges(input) {
            let Some(offset) = signature.find(&range.bytes) else {
                continue;
            };
            let Some(address) = range
                .base
                .checked_add(offset)
                .and_then(|base| base.checked_add(8))
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::majiro3(),
            }]);
        }
        DiscoveryResult::NoMatch
    }

    fn insert_majiro2_hookx(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(MAJIRO4_SIGNATURE);
        for range in executable_ranges(input) {
            if let Some(offset) = signature.find(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) =
                    find_enclosing_aligned_function(range, match_address, MAX_FUNCTION_SIZE)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::majiro4(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    fn insert_majiro3_hook(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(MAJIRO3_HOOK_SIGNATURE);
        for range in executable_ranges(input) {
            let window = range.bytes.len().min(X64_MAX_REL_ADDR);
            let Some(offset) = signature.find(&range.bytes[..window]) else {
                continue;
            };
            let Some(address) = range.base.checked_add(offset) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::majiro_3(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/majiro.rs"]
mod tests;
