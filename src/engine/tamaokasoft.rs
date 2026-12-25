use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const TEXT_OUT_MODULE: &str = "gdi32.dll";
pub const TEXT_OUT_SYMBOL: &str = "TextOutA";

const ACV_FILES: &[&str] = &[
    "ac.acv",
    "bg.acv",
    "char.acv",
    "ed.acv",
    "info.acv",
    "op.acv",
    "se.acv",
    "snr.acv",
    "voice.acv",
];

impl HookConfig {
    pub fn tamaokasoft() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TamaokaSoft",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TamaokaSoftAdapter;

impl TamaokaSoftAdapter {
    pub const fn name(self) -> &'static str {
        "TamaokaSoft"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = ACV_FILES.iter().map(|p| FileEvidence::parse(p)).collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        text_out: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(addr) = text_out else {
            return DiscoveryResult::NoMatch;
        };
        DiscoveryResult::Found(vec![HookCandidate {
            address: addr,
            config: HookConfig::tamaokasoft(),
        }])
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/tamaokasoft.rs"]
mod tests;
