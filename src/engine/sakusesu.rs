use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_xref_reverse_check_call_op,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const CLASSIFIERS: [&str; 3] = ["3C A0 73", "3C C0 73", "3C 80 73"];

const XREF_WINDOW: usize = 0x10000;

impl HookConfig {
    pub fn sakusesu() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "sakusesu",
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
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SakusesuAdapter;

impl SakusesuAdapter {
    pub const fn name(self) -> &'static str {
        "sakusesu"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("SCRIPT/*.AFS").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates: Vec<HookCandidate> = Vec::new();
        for sig in CLASSIFIERS {
            let pat = BytePattern::must_parse(sig);
            for range in input.ranges().iter().filter(|r| r.executable) {
                for offset in pat.scan(&range.bytes) {
                    let Some(addr) = range.base.checked_add(offset) else {
                        continue;
                    };
                    let Some(function) =
                        find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                    else {
                        continue;
                    };
                    if !candidates.iter().any(|c| c.address == function) {
                        candidates.push(HookCandidate {
                            address: function,
                            config: HookConfig::sakusesu(),
                        });
                    }

                    let from = addr.saturating_sub(XREF_WINDOW);
                    let to = addr.wrapping_add(XREF_WINDOW);
                    for caller in find_xref_reverse_check_call_op(range, function, 0xe8) {
                        if caller < from || caller >= to {
                            continue;
                        }
                        let Some(caller_function) =
                            find_enclosing_aligned_function(range, caller, MAX_FUNCTION_SIZE)
                        else {
                            continue;
                        };
                        if caller_function == function
                            || candidates.iter().any(|c| c.address == caller_function)
                        {
                            continue;
                        }
                        candidates.push(HookCandidate {
                            address: caller_function,
                            config: HookConfig::sakusesu(),
                        });
                    }
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(SakusesuAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/sakusesu.rs"]
mod tests;
