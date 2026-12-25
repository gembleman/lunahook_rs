use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

pub const NEXTON_SIG: &str = "57 8b c3 e8 ?? ?? ?? ?? 89 44 24 18 85 c0 0f 84 ?? ?? ?? ??";

pub const NEXTON2_SIG: &str = "8b 44 24 04 8b 4c 24 08 50 51 e8 ?? ?? ?? ?? 83 c4 08";

pub const NEXTON3_SIG: &str = "8b 54 24 04 8b 4c 24 08 52 51 e8 ?? ?? ?? ?? 83 c4 08";

impl HookConfig {
    pub fn nexton1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NEXTON",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edi),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn nexton2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NEXTON2",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_STRING,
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

    pub fn nexton3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NEXTON3",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_STRING,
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
pub struct NextonAdapter;

impl NextonAdapter {
    pub const fn name(self) -> &'static str {
        "Nexton"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            let match_ainfo = FileEvidence::parse("aInfo.db").matches_any(input);
            let nexton_all_files = [
                "cfg.cfg",
                "SystemConfig.exe",
                "data.arc",
                "se_000.arc",
                "voice_000.arc",
            ];
            let match_all = nexton_all_files
                .iter()
                .all(|p| FileEvidence::parse(p).matches_any(input));
            let match_comn = FileEvidence::parse("comnArc.arc").matches_any(input);
            match_ainfo || match_all || match_comn
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let match_ainfo = FileEvidence::parse("aInfo.db").matches_any(input);

        let nexton_all_files = [
            "cfg.cfg",
            "SystemConfig.exe",
            "data.arc",
            "se_000.arc",
            "voice_000.arc",
        ];
        let match_all = nexton_all_files
            .iter()
            .all(|p| FileEvidence::parse(p).matches_any(input));

        let match_comn = FileEvidence::parse("comnArc.arc").matches_any(input);

        if match_ainfo || match_all || match_comn {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat1 = BytePattern::must_parse(NEXTON_SIG);
        let pat2 = BytePattern::must_parse(NEXTON2_SIG);
        let pat3 = BytePattern::must_parse(NEXTON3_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat1.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + 8) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::nexton1(),
                    });
                }
            }

            for offset in pat2.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::nexton2(),
                    });
                }
            }

            for offset in pat3.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::nexton3(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(NextonAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/nexton.rs"]
mod tests;
