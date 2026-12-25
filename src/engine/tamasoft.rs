use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ExportSymbol,
};
use crate::params::HookType;

const MODULE: &str = "gdi32.dll";

const SYMBOL: &str = "TextOutA";

const FILE_EVIDENCE: &[&str] = &[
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
    const fn tamasoft() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "tamasoft",
            hook_type: HookType::USING_STRING.union(HookType::USING_SPLIT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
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

fn find_export(input: &dyn ExportInput) -> Option<&ExportSymbol> {
    input
        .exports()
        .iter()
        .find(|export| export.module.eq_ignore_ascii_case(MODULE) && export.symbol == SYMBOL)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TamasoftAdapter;

impl TamasoftAdapter {
    pub const fn name(self) -> &'static str {
        "tamasoft"
    }

    pub const fn module(self) -> &'static str {
        MODULE
    }

    pub const fn symbol(self) -> &'static str {
        SYMBOL
    }

    pub const fn config(self) -> HookConfig {
        HookConfig::tamasoft()
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(FILE_EVIDENCE)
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

    pub fn discover(self, input: &dyn ExportInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        match find_export(input) {
            Some(export) => DiscoveryResult::Found(vec![HookCandidate {
                address: export.address,
                config: self.config(),
            }]),
            None => DiscoveryResult::NoMatch,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/tamasoft.rs"]
mod tests;
