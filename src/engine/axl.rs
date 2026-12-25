use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

pub const AXL_SIG: &str = "0F 95 C2 33 C0 B9 41 00 00 00";

pub const TAILWIND_SIG: &str = "55 8B EC 56 8B F0 3B 9E 8C F8 00 00 57";

impl HookConfig {
    pub fn axl() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AXL",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn tailwind() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TAILWIND",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Eax),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AxlAdapter;

impl AxlAdapter {
    pub const fn name(self) -> &'static str {
        "AXL"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("script.arc")
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("script.arc").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat_axl = BytePattern::must_parse(AXL_SIG);
        let pat_tailwind = BytePattern::must_parse(TAILWIND_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_axl.scan(&range.bytes) {
                if let Some(fn_addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|addr| find_enclosing_aligned_function(range, addr, 0x1000))
                {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::axl(),
                    });
                }
            }

            for offset in pat_tailwind.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::tailwind(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(AxlAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/axl.rs"]
mod tests;
