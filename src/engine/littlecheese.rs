use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::reverse_find_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG: &str = "81 FA 40 81 00 00 75";

const ALIGN: &[u8] = &[0x83, 0xC4];

const PROLOGUE_MARKER: u32 = 0x5557_5653;

fn littlecheese_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, &[0x81, 0x40]);
}

impl HookConfig {
    fn littlecheese_base() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "littlecheese",
            hook_type: HookType::USING_CHAR.union(HookType::CODEC_ANSI_BE),
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(littlecheese_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn littlecheese_prologue() -> Self {
        Self {
            ..Self::littlecheese_base()
        }
    }

    pub fn littlecheese_split() -> Self {
        Self {
            hook_type: Self::littlecheese_base()
                .hook_type
                .union(HookType::NO_CONTEXT)
                .union(HookType::USING_SPLIT),
            split: Some(super::config::SplitSpec {
                source: ExtractionSource::Register(Register::Edx),
                indirect: None,
            }),
            ..Self::littlecheese_base()
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LittlecheeseAdapter;

impl LittlecheeseAdapter {
    pub const fn name(self) -> &'static str {
        "littlecheese"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*.bmx").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let align = BytePattern::from_bytes_mask(ALIGN, &vec![u8::MAX; ALIGN.len()])
            .expect("littlecheese align pattern is non-empty");
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(align_addr) = reverse_find_in_range(&align, range, addr, 0x100) else {
                    continue;
                };

                let idx = align_addr.wrapping_sub(range.base);
                let prologue = idx >= 4
                    && u32::from_le_bytes(
                        range.bytes[idx - 4..idx]
                            .try_into()
                            .expect("4-byte prologue marker"),
                    ) == PROLOGUE_MARKER;
                candidates.push(HookCandidate {
                    address: if prologue { align_addr - 4 } else { align_addr },
                    config: if prologue {
                        HookConfig::littlecheese_prologue()
                    } else {
                        HookConfig::littlecheese_split()
                    },
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(LittlecheeseAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/littlecheese.rs"]
mod tests;
