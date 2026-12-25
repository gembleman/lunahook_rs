use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const FILE_EVIDENCE: [&str; 7] = [
    "bgm.dat",
    "data.dat",
    "image.dat",
    "se.dat",
    "story.dat",
    "system.dat",
    "voice.dat",
];

const SIG: &str = "57 56 55 53 83 EC 08 8B ?? ?? ?? 88 0C ?? 8B C1 25 00 FF 00 00 C1 E8 08 8B D1 81 E2 00 00 FF 00 88 ?? 24 01 C1 EA 10 88 ?? 24 02 81 E1 00 00 00 FF C1 E9 18 88 ?? 24 03";

impl HookConfig {
    fn nugsystem() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NUGSystem",
            hook_type: HookType::USING_CHAR | HookType::CODEC_ANSI_BE,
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
pub struct NUGSystemAdapter;

impl NUGSystemAdapter {
    pub const fn name(self) -> &'static str {
        "NUGSystem"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = FILE_EVIDENCE
            .iter()
            .map(|p| FileEvidence::parse(p))
            .collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(off) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(off) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config: HookConfig::nugsystem(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(NUGSystemAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/nugsystem.rs"]
mod tests;
