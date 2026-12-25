use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_enclosing_aligned_function_strict,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::{FilterBuffer, new_line_char_to_space_a};
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub const TEXT_OUT_A_MODULE: &str = "gdi32.dll";
pub const TEXT_OUT_A_SYMBOL: &str = "TextOutA";

const JZ_SIG: &str = "3C 40 75";

const JNZ_SIG: &str = "3C 40 0F 85";

const E8_WINDOW: usize = 0x20;

const TRI2_SIG: &str = "0F 57 ?? 68 0F 27 00 00 0F 57 ??";

const PIX_SIG: &str = "50 E8 ?? ?? ?? ?? 8B 83 ?? ?? ?? ?? 8D 8D ?? ?? ?? ?? 83 7D 44 10 FF 75 40";

impl HookConfig {
    pub fn triangle() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Triangle",
            hook_type: HookType::USING_STRING,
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

    pub fn triangle2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "triangle",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8 | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                encoding: SourceEncoding::Utf8,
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

    pub fn triangle_pix() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TrianglePix",
            hook_type: HookType::CODEC_UTF8 | HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(
                |buffer: &mut crate::filters::FilterBuffer, _hp: &crate::params::HookParam| {
                    new_line_char_to_space_a(buffer);
                },
            ),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn triangle2_text_out_a() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Triangle2_TextOutA",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                indirect: None,
            }),
            filter: Some(triangle2_text_out_a_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn triangle2_text_out_a_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    const SJIS_DOWN_TRIANGLE: &[u8] = b"\x81\xa5";
    if buffer
        .as_bytes()
        .windows(2)
        .any(|window| window == SJIS_DOWN_TRIANGLE)
    {
        buffer.clear();
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TriangleAdapter;

impl TriangleAdapter {
    pub const fn name(self) -> &'static str {
        "Triangle"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Execle.exe").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(candidate) = insert_triangle_in_range(range) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

fn insert_triangle_in_range(range: &ScanRange) -> Option<HookCandidate> {
    let bytes = &range.bytes;
    let jz = BytePattern::must_parse(JZ_SIG);
    let jnz = BytePattern::must_parse(JNZ_SIG);

    for i in 0..=bytes.len().saturating_sub(4) {
        let j = if i + 3 < bytes.len() && jz.matches(&bytes[i..i + 3]) {
            Some(i + 4 + bytes[i + 3] as usize)
        } else if i + 8 <= bytes.len() && jnz.matches(&bytes[i..i + 4]) {
            let disp = i32::from_le_bytes(bytes[i + 4..i + 8].try_into().unwrap());
            Some((i + 4).wrapping_add_signed(disp as isize))
        } else {
            None
        };
        let Some(j) = j else {
            continue;
        };
        if j >= bytes.len() {
            continue;
        }

        let window_end = j.saturating_add(E8_WINDOW).min(bytes.len());
        let k = (j..window_end).find(|&k| bytes[k] == 0xe8)?;
        if k + 9 > bytes.len() {
            continue;
        }
        let disp = i32::from_le_bytes(bytes[k + 1..k + 5].try_into().unwrap());
        let Some(t_rel) = k.checked_add_signed(5 + disp as isize) else {
            continue;
        };
        let t_abs = range.base.checked_add(t_rel)?;
        if t_rel >= bytes.len() {
            continue;
        }
        return Some(HookCandidate {
            address: t_abs,
            config: HookConfig::triangle(),
        });
    }
    None
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Triangle2Adapter;

impl Triangle2Adapter {
    pub const fn name(self) -> &'static str {
        "Triangle2"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("pix.bin"),
                FileEvidence::parse("pix.xml"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let tri2 = self.discover_triangle2(input);
        match tri2 {
            DiscoveryResult::Found(_) => tri2,
            _ => self.discover_pix(input),
        }
    }

    pub fn discover_triangle2(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(TRI2_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = super::config::resolve_scan_match(
                    super::config::AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::triangle2(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover_pix(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(PIX_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let window = range.bytes.len().min(X64_MAX_REL_ADDR);
            if let Some(offset) = pat.find(&range.bytes[..window]) {
                let Some(address) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::triangle_pix(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

fn live_range(low: usize, high: usize) -> Option<ScanRange> {
    let length = high.checked_sub(low)?;
    let bytes = crate::engine::safe_read::bytes(low, length)?;
    ScanRange::new(low, bytes, true)
}

fn live_enclosing_aligned_function(address: usize) -> Option<usize> {
    let start = address.saturating_sub(MAX_FUNCTION_SIZE) & !0xf;
    let length = address.checked_sub(start)?.checked_add(0x10)?;
    let range = live_range(start, start.checked_add(length)?)?;
    find_enclosing_aligned_function(&range, address, MAX_FUNCTION_SIZE)
}

fn live_enclosing_aligned_function_strict(address: usize) -> Option<usize> {
    let start = address.saturating_sub(MAX_FUNCTION_SIZE) & !0xf;
    let length = address.checked_sub(start)?.checked_add(0x10)?;
    let range = live_range(start, start.checked_add(length)?)?;
    find_enclosing_aligned_function_strict(&range, address, MAX_FUNCTION_SIZE)
}

fn triangle_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    const JMP_SHORT_OPCODE: u8 = 0xeb;
    let stack = context.hook().stack as usize;
    let Some(return_address) = crate::engine::safe_read::usize(stack) else {
        return TriggerOutcome::Miss;
    };
    let Some(mut address) = live_enclosing_aligned_function(return_address) else {
        return TriggerOutcome::Miss;
    };
    if crate::engine::safe_read::u8(address.wrapping_sub(2)) == Some(JMP_SHORT_OPCODE) {
        let Some(strict_address) = live_enclosing_aligned_function_strict(return_address) else {
            return TriggerOutcome::Miss;
        };
        address = strict_address;
    }
    context.install(HookCandidate {
        address,
        config: HookConfig::triangle2_text_out_a(),
    });
    TriggerOutcome::Matched
}

pub fn triangle_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        TEXT_OUT_A_MODULE,
        TEXT_OUT_A_SYMBOL,
        TriggerRearmPolicy::Never,
        triangle_trigger,
    )
}

super::impl_engine_adapter!(Triangle2Adapter, certain = true);

#[cfg(test)]
#[path = "../../tests/unit/engine/triangle.rs"]
mod tests;
