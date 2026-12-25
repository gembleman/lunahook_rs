use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};

pub const OVERDRIVE_SIG: &str = "56 57 8B 7C 24 0C 32 C0 85 FF 8B F1 0F 84 ?? 00 00 00";

pub fn overdrive_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"\\p\\l");
}

impl HookConfig {
    pub fn overdrive() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "OVERDRIVE",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(overdrive_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OverdriveAdapter;

impl OverdriveAdapter {
    pub const fn name(self) -> &'static str {
        "OVERDRIVE"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            let has_bgm = FileEvidence::parse("DATA/bgm.vfa").matches_any(input)
                || FileEvidence::parse("DATA\\bgm.vfa").matches_any(input);
            let has_grp = FileEvidence::parse("DATA/grp.vfa").matches_any(input)
                || FileEvidence::parse("DATA\\grp.vfa").matches_any(input);
            let has_scr = FileEvidence::parse("DATA/SCR.arc").matches_any(input)
                || FileEvidence::parse("DATA\\SCR.arc").matches_any(input);
            let has_snd = FileEvidence::parse("DATA/snd.vfa").matches_any(input)
                || FileEvidence::parse("DATA\\snd.vfa").matches_any(input);

            has_bgm && has_grp && has_scr && has_snd
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let has_bgm = FileEvidence::parse("DATA/bgm.vfa").matches_any(input)
            || FileEvidence::parse("DATA\\bgm.vfa").matches_any(input);
        let has_grp = FileEvidence::parse("DATA/grp.vfa").matches_any(input)
            || FileEvidence::parse("DATA\\grp.vfa").matches_any(input);
        let has_scr = FileEvidence::parse("DATA/SCR.arc").matches_any(input)
            || FileEvidence::parse("DATA\\SCR.arc").matches_any(input);
        let has_snd = FileEvidence::parse("DATA/snd.vfa").matches_any(input)
            || FileEvidence::parse("DATA\\snd.vfa").matches_any(input);

        if has_bgm && has_grp && has_scr && has_snd {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(OVERDRIVE_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::overdrive(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(OverdriveAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/overdrive.rs"]
mod tests;
