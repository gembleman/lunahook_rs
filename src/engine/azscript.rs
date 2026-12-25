use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::discovery::BytePattern;
use crate::params::HookType;

pub const ARCHIVE_FILES: &[&str] = &[
    "scenario.axr",
    "bgm.axr",
    "cg.axr",
    "movie.axr",
    "voice.axr",
    "se.axr",
];

pub const SIGNATURE: &str = "8b 44 24 10 56 8b 74 24 08 6a 00 50 56 e8 ?? ?? ?? ?? 83 c4 0c 85 c0 7c ?? 8b 4e ?? 8d 54 24 1c 51 52 e8 ?? ?? ?? ?? 85 c0 74 ??";

impl HookConfig {
    pub fn azscript() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AZScript",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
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

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AzScriptAdapter;

impl AzScriptAdapter {
    pub const fn name(self) -> &'static str {
        "AZScript"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(ARCHIVE_FILES)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pattern = BytePattern::must_parse(SIGNATURE);
        for range in input.ranges() {
            let Some(offset) = pattern.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config: HookConfig::azscript(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(AzScriptAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/azscript.rs"]
mod tests;
