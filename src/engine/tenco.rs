use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, LengthOffset,
    Register, SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_between_bytes, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;
use crate::text::TextReadOptions;
use std::num::NonZeroI16;

pub const TENCO_SIG1: &str = "8d 5c 24 24 e8 ?? ?? ?? ?? e9 ?? ??";
pub const TENCO_SIG2: &str = "8b 5c 24 24 e8 ?? ?? ?? ?? e9 ?? ??";

pub const LWSCRIPT_SIG: &str = "8b 44 24 04 8b 4c 24 08 50 51 e8 ?? ?? ?? ?? 83 c4 08";

pub const LWSCRIPT2_SIG: &str = "8b 54 24 04 8b 4c 24 08 52 51 e8 ?? ?? ?? ?? 83 c4 08";

pub const TENCO_H_SIG: &str = "75 ?? 43 3b 5e 14";

pub fn tenco_ruby_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let bytes = re_sub_bytes(buffer.as_bytes(), r"<.*?>", "");
    buffer.assign_bytes(&bytes);
    string_filter_between_bytes(buffer, b"(", b")");
    string_filter_bytes(buffer, b"&,");
    string_filter_bytes(buffer, b"&.");
}

impl HookConfig {
    pub fn tenco_main() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Tenco",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ebx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(16 * 1024),
                indirect: Indirection::Indirect { index: 4 },
                length_offset: Some(LengthOffset::new(1).unwrap_or(NonZeroI16::MIN)),
                padding: 0,
            },
            split: None,
            filter: Some(tenco_ruby_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn lwscript() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "LWScript",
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

    pub fn lwscript2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "LWScript2",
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

    pub fn tenco_h() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Tenco",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(tenco_ruby_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TencoAdapter;

impl TencoAdapter {
    pub const fn name(self) -> &'static str {
        "Tenco"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| FileEvidence::parse("Check.mdx").matches_any(input))
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("Check.mdx").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat_tenco1 = BytePattern::must_parse(TENCO_SIG1);
        let pat_tenco2 = BytePattern::must_parse(TENCO_SIG2);
        let pat_lw1 = BytePattern::must_parse(LWSCRIPT_SIG);
        let pat_lw2 = BytePattern::must_parse(LWSCRIPT2_SIG);
        let pat_h = BytePattern::must_parse(TENCO_H_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_tenco1
                .scan(&range.bytes)
                .into_iter()
                .chain(pat_tenco2.scan(&range.bytes))
            {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::tenco_main(),
                    });
                }
            }

            for offset in pat_lw1.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::lwscript(),
                    });
                }
            }

            for offset in pat_lw2.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::lwscript2(),
                    });
                }
            }

            for offset in pat_h.scan(&range.bytes) {
                if let Some(fn_addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|addr| find_enclosing_aligned_function(range, addr, 0x100))
                {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::tenco_h(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(TencoAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/tenco.rs"]
mod tests;
