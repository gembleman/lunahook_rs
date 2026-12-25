use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::reverse_find_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SIG: &str = "3B D8 72 45 83 F9 10 72 04 8B 16 EB 02";

const FUNCSTART: &[u8] = &[0x55, 0x8b, 0xec, 0x53, 0x8b, 0x5d, 0x08];

impl HookConfig {
    pub fn footy2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Footy2",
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
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Footy2Adapter;

impl Footy2Adapter {
    pub const fn name(self) -> &'static str {
        "Footy2"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Footy2.dll").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let func = BytePattern::from_bytes_mask(FUNCSTART, &vec![u8::MAX; FUNCSTART.len()])
            .expect("Footy2 funcstart is non-empty");
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(func_addr) = reverse_find_in_range(&func, range, addr, 0x100) {
                    candidates.push(HookCandidate {
                        address: func_addr,
                        config: HookConfig::footy2(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(Footy2Adapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/footy2.rs"]
mod tests;
