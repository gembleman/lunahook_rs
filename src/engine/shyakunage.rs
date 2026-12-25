use super::check::{CheckBy, check};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, resolve_scan_match,
};
use super::scan::MAX_FUNCTION_SIZE;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    EngineAdapter, ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SIGNATURE: [u8; 8] = [0x25, 0xff, 0xff, 0x00, 0x00, 0xc1, 0xe8, 0x04];

const FILE_EVIDENCE: &str = "image.dat";

impl HookConfig {
    const fn shyakunage() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "shyakunage",
            hook_type: HookType::USING_STRING,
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
pub struct ShyakunageAdapter;

impl ShyakunageAdapter {
    pub const fn name(self) -> &'static str {
        "shyakunage"
    }

    pub const fn config(self) -> HookConfig {
        HookConfig::shyakunage()
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::File(FILE_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn detected(self, input: &dyn DetectionInput) -> bool {
        self.detect(input) == DetectionResult::Match
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pattern = BytePattern::from_bytes_mask(&SIGNATURE, &[u8::MAX; SIGNATURE.len()])
            .expect("shyakunage signature is non-empty");
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|range| range.executable) {
            for offset in pattern.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(address) = resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address,
                    config: self.config(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

impl EngineAdapter for ShyakunageAdapter {
    type Candidate = HookCandidate;

    fn name(&self) -> &'static str {
        "shyakunage"
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn discover(&self, input: &dyn ScanInput) -> CommonDiscoveryResult<Self::Candidate> {
        (*self).discover(input)
    }

    fn is_engine_certain(&self) -> bool {
        false
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/shyakunage.rs"]
mod tests;
