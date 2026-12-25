use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const MARKER: &[u8] = b"$L";
const SIG: &str = "50 8D 4D ?? E8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8D 4D ?? E8";

impl HookConfig {
    pub fn interheart() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Interheart",
            hook_type: HookType::USING_STRING.union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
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
pub struct InterheartAdapter;

impl InterheartAdapter {
    pub const fn name(self) -> &'static str {
        "Interheart"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Pack\\*.fpk").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(marker_off) = offset.checked_add(10) else {
                    continue;
                };
                let Some(imm) = range.bytes.get(marker_off..marker_off + 4) else {
                    continue;
                };
                let asc_addr =
                    u32::from_le_bytes(imm.try_into().expect("4-byte push immediate")) as usize;

                let Some(rel) = asc_addr.checked_sub(range.base) else {
                    continue;
                };
                if rel + MARKER.len() > range.bytes.len()
                    || &range.bytes[rel..rel + MARKER.len()] != MARKER
                {
                    continue;
                }
                if let Some(addr) = range.base.checked_add(offset + 4) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::interheart(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(InterheartAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/interheart.rs"]
mod tests;
