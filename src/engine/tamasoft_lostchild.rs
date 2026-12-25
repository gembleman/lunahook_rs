use super::check::{FileEvidence, check_file_all};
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
use crate::text::TextReadOptions;

const SIG: &str = "8A 4D 00 84 C9 0F 84 ?? ?? ?? ?? 80 F9 81 72 05 80 F9 9F 76 12 80 F9 E0 0F 82 ?? ?? ?? ?? 80 F9 FC 0F 87 ?? ?? ?? ??";

const SIG2: &str = "8A 45 00 C7 ?? ?? ?? ?? ?? ?? ?? 84 C0 0F 84 ?? ?? ?? ?? 3C 81 72 04 3C 9F 76 10 3C E0 0F 82 ?? ?? ?? ?? 3C FC 0F 87 ?? ?? ?? ??";

impl HookConfig {
    pub fn tamasoft_lostchild() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TamaSoft",
            hook_type: HookType::USING_STRING.union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ebp),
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
pub struct TamaSoftLostchildAdapter;

impl TamaSoftLostchildAdapter {
    pub const fn name(self) -> &'static str {
        "TamaSoft"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check_file_all(
            input,
            &[
                FileEvidence::parse("data.epk"),
                FileEvidence::parse("data.e01"),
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
                    candidates.push(HookCandidate {
                        address: range.base + offset,
                        config: HookConfig::tamasoft_lostchild(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(TamaSoftLostchildAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/tamasoft_lostchild.rs"]
mod tests;
