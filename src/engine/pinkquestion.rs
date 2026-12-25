use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{find_enclosing_aligned_function, find_xref_reverse_check_call_op};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const SIG: &str = "3D 9F 82 00 00 BD 02 00 00 00 7C ?? 3D F1 82 00 00 7F ?? 33 ED 3D 41 81 00 00 7C ?? 3D 9A 82 00 00 7E ?? 3D 40 83 00 00 7C ?? 3D 8F 87 00 00 7F ??";

const INNER_WINDOW: usize = 0x20;

const CALLER_WINDOW: usize = 0x40;

impl HookConfig {
    pub fn pink_question() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "PinkQuestion",
            hook_type: HookType::USING_CHAR | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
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
pub struct PinkQuestionAdapter;

impl PinkQuestionAdapter {
    pub const fn name(self) -> &'static str {
        "PinkQuestion"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("nayuta.exe"),
                FileEvidence::parse("data.0*"),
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
            let Some(offset) = pat.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(function) = find_enclosing_aligned_function(range, addr, INNER_WINDOW) else {
                continue;
            };

            let mut xrefs = Vec::new();
            for r in input.ranges().iter().filter(|r| r.executable) {
                xrefs.extend(find_xref_reverse_check_call_op(r, function, 0xe8));
            }
            if xrefs.len() != 1 {
                return DiscoveryResult::NoMatch;
            }
            let caller = xrefs[0];
            let Some(caller_range) = input
                .ranges()
                .iter()
                .find(|r| r.executable && caller >= r.base && caller < r.base + r.bytes.len())
            else {
                return DiscoveryResult::NoMatch;
            };
            let Some(hook) = find_enclosing_aligned_function(caller_range, caller, CALLER_WINDOW)
            else {
                return DiscoveryResult::NoMatch;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: hook,
                config: HookConfig::pink_question(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(PinkQuestionAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/pinkquestion.rs"]
mod tests;
