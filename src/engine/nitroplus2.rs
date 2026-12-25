use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_push_imm32_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;
use crate::text::TextReadOptions;

const NP_SIG_A: &str = "55 8B EC FF 75 10 FF 75 0C E8 ?? ?? FF FF";

const NP_SIG_B: &str = "55 8B EC FF 75 0C E8 ?? ?? FF FF";

const PRINT_LITERAL: &str = "70 72 69 6E 74 00";

const PRINT_HEAD: &str = "53 57 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B CE E8 ?? ?? ?? ??";

const SECOND_PUSH_IMM32: usize = 6;

pub fn print_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = re_sub_bytes(buffer.as_bytes(), "<I>", "");
    let s = re_sub_bytes(&s, "</I>", "");
    buffer.assign_bytes(&s);
}

impl HookConfig {
    pub fn nitroplus3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Nitroplus3",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(print_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn nitro_plus() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NitroPlus",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Utf16,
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
pub struct Nitroplus2Adapter;

impl Nitroplus2Adapter {
    pub const fn name(self) -> &'static str {
        "Nitroplus2"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*.npk").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn hprint(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let literal = BytePattern::must_parse(PRINT_LITERAL);
        let head = BytePattern::must_parse(PRINT_HEAD);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = literal.find(&range.bytes) else {
                continue;
            };
            let Some(literal_addr) = range.base.checked_add(offset) else {
                continue;
            };
            let end = range.base + range.bytes.len();
            let Some(addr) = find_push_imm32_in_range(range, literal_addr, range.base, end) else {
                continue;
            };

            let Some(idx) = addr.checked_sub(range.base) else {
                continue;
            };
            if idx < 2 {
                continue;
            }
            let start = idx - 2;
            if start + PRINT_HEAD_BYTES > range.bytes.len() {
                continue;
            }
            if !head.matches(&range.bytes[start..start + PRINT_HEAD_BYTES]) {
                continue;
            }

            let imm = u32::from_le_bytes(
                range.bytes[idx + SECOND_PUSH_IMM32..idx + SECOND_PUSH_IMM32 + 4]
                    .try_into()
                    .expect("4-byte immediate read"),
            ) as usize;
            if imm != 0 {
                out.push(HookCandidate {
                    address: imm,
                    config: HookConfig::nitroplus3(),
                });
            }
        }
        out
    }

    fn insert_nitro_plus(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        for sig in [NP_SIG_A, NP_SIG_B] {
            let pat = BytePattern::must_parse(sig);
            for range in input.ranges().iter().filter(|r| r.executable) {
                if let Some(offset) = pat.find(&range.bytes) {
                    let Some(addr) = range.base.checked_add(offset) else {
                        continue;
                    };
                    out.push(HookCandidate {
                        address: addr,
                        config: HookConfig::nitro_plus(),
                    });
                }
            }
        }
        out
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Self::hprint(input);
        candidates.extend(Self::insert_nitro_plus(input));
        DiscoveryResult::from_candidates(candidates)
    }
}

const PRINT_HEAD_BYTES: usize = 19;

super::impl_engine_adapter!(Nitroplus2Adapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/nitroplus2.rs"]
mod tests;
