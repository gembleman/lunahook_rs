use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const SIG: &str = "66 3D 40 87 72 ?? 66 3D 9F 87 77 ?? 25 F0 00 00 00 5F 83 E8 40 C1 F8 04 83 C0 38 8D 0C 40 B8 02 00 00 00 C1 E1 03 89 4E 04 5E 5D C3";

const ENCLOSING_WINDOW: usize = 0x80;

impl HookConfig {
    pub fn milk() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Milk",
            hook_type: HookType::USING_CHAR | HookType::DATA_INDIRECT,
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
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MilkAdapter;

impl MilkAdapter {
    pub const fn name(self) -> &'static str {
        "Milk"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("bcg.rsa"),
                FileEvidence::parse("demo.rsa"),
                FileEvidence::parse("font.rsa"),
                FileEvidence::parse("mask.rsa"),
                FileEvidence::parse("parts.rsa"),
                FileEvidence::parse("script.rsa"),
                FileEvidence::parse("se.rsa"),
                FileEvidence::parse("voice.rsa"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) = find_enclosing_aligned_function(range, addr, ENCLOSING_WINDOW)
                else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: function,
                    config: HookConfig::milk(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(MilkAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/milk.rs"]
mod tests;
