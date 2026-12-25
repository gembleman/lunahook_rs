use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::find_funcstart;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SIG_PROLOGUE: &str = "55 8B EC 83 EC 38 53 56 8B F1";
const SIG_CALLER: &str = "FF 75 08 8B CE";

const CALLER_LEN: usize = 5;

impl HookConfig {
    pub fn ags() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "HOOK_AGS",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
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
pub struct AgsAdapter;

impl AgsAdapter {
    pub const fn name(self) -> &'static str {
        "AGS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        for pattern in ["voice/*.pk", "sound/*.pk", "misc/*.pk"] {
            if FileEvidence::parse(pattern).matches_any(input) {
                return DetectionResult::Match;
            }
        }
        DetectionResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        let prologue = BytePattern::must_parse(SIG_PROLOGUE);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in prologue.scan(&range.bytes) {
                let Some(target) = range.base.checked_add(offset) else {
                    continue;
                };

                for caller in find_relative_callers(range, target) {
                    let Some(func) = find_funcstart(range, caller, 0x100) else {
                        continue;
                    };
                    candidates.push(HookCandidate {
                        address: func,
                        config: HookConfig::ags(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn find_relative_callers(range: &ScanRange, target: usize) -> Vec<usize> {
    let mut result = Vec::new();
    let caller = BytePattern::must_parse(SIG_CALLER);
    for offset in caller.scan(&range.bytes) {
        let Some(m) = range.base.checked_add(offset) else {
            continue;
        };
        let rel_addr = m.wrapping_add(CALLER_LEN);
        let rel_bytes = range
            .bytes
            .get(offset + CALLER_LEN + 1..offset + CALLER_LEN + 5)
            .and_then(|slice| slice.try_into().ok());
        let Some(rel_bytes) = rel_bytes else {
            continue;
        };
        if range.bytes.get(offset + CALLER_LEN) != Some(&0xE8) {
            continue;
        }
        let rel = u32::from_le_bytes(rel_bytes);
        let expected = (target as u32)
            .wrapping_sub(m as u32)
            .wrapping_sub(CALLER_LEN as u32 + 5);
        if rel == expected {
            result.push(m);
        }
        let _ = rel_addr;
    }
    result
}

super::impl_engine_adapter!(AgsAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/ags.rs"]
mod tests;
