use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::discovery::BytePattern;
use crate::params::HookType;

pub const ARCHIVE_FILES: &[&str] = &[
    "voice.arc",
    "music.arc",
    "script.arc",
    "sound.arc",
    "sysgraph.arc",
    "system.arc",
    "graphic.arc",
];

pub const SIGNATURE: &str =
    "8a 1f 8a c3 34 20 04 5f 3c 3b 77 15 66 8b 17 8b ?? ?? ?? b9 02 00 00 00 66 89 54 24 10 03 f9";

impl HookConfig {
    pub fn azsystem() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AZSystem",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edi),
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
pub struct AzSystemAdapter;

impl AzSystemAdapter {
    pub const fn name(self) -> &'static str {
        "AZSystem"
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
                config: HookConfig::azsystem(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(AzSystemAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/azsystem.rs"]
mod tests;
