use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::find_funcstart;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const SIG: &str = "81 ?? 00 01 00 00 8B F0 76 07 81 6D F4 00 80 00 00";
const SIG2: &str = "81 ?? 00 01 00 00 76 07 81 6D F4 00 80 00 00";

impl HookConfig {
    pub fn ruf() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Ruf",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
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
pub struct RufAdapter;

impl RufAdapter {
    pub const fn name(self) -> &'static str {
        "Ruf"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check_file_all(
            input,
            &[
                FileEvidence::parse("*.arc"),
                FileEvidence::parse("*.scb"),
                FileEvidence::parse("*.wsm"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();

        for sig in [SIG, SIG2] {
            let pat = BytePattern::must_parse(sig);
            for range in input.ranges().iter().filter(|r| r.executable) {
                for offset in pat.scan(&range.bytes) {
                    if let Some(addr) = range
                        .base
                        .checked_add(offset)
                        .and_then(|a| find_funcstart(range, a, 0x100))
                    {
                        candidates.push(HookCandidate {
                            address: addr,
                            config: HookConfig::ruf(),
                        });
                    }
                }
            }
            if !candidates.is_empty() {
                return DiscoveryResult::Found(candidates);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(RufAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/ruf.rs"]
mod tests;
