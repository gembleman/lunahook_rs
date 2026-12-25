use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, LengthOffset,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ExportSymbol,
};
use crate::params::HookType;
use crate::text::TextReadOptions;

const MODULE: &str = "gdi32.dll";

const SYMBOL: &str = "TextOutA";

const FILE_EVIDENCE: &[&str] = &[
    "ags.exe",
    "bg.dat",
    "bgm.dat",
    "mov.dat",
    "script.dat",
    "voice.dat",
];

impl HookConfig {
    const fn erogos() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Erogos",
            hook_type: HookType::USING_STRING.union(HookType::USING_SPLIT),
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(16 * 1024),
                indirect: Indirection::Direct,

                length_offset: Some(LengthOffset::new(5).expect("5 is non-zero")),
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

fn find_export(input: &dyn ExportInput) -> Option<&ExportSymbol> {
    input
        .exports()
        .iter()
        .find(|export| export.module.eq_ignore_ascii_case(MODULE) && export.symbol == SYMBOL)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ErogosAdapter;

impl ErogosAdapter {
    pub const fn name(self) -> &'static str {
        "Erogos"
    }

    pub const fn module(self) -> &'static str {
        MODULE
    }

    pub const fn symbol(self) -> &'static str {
        SYMBOL
    }

    pub const fn config(self) -> HookConfig {
        HookConfig::erogos()
    }

    pub const fn is_engine_certain(self) -> bool {
        false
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
#[path = "../../tests/unit/engine/erogos.rs"]
mod tests;
