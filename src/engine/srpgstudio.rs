use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ExportSymbol,
};
use crate::params::HookType;

pub const MODULE: &str = "OLEAUT32.dll";

pub const SYMBOL: &str = "SysAllocString";

const FILE_EVIDENCE: &str = "runtime.rts";

impl HookConfig {
    const fn srpg_studio() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SRPGStudio",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf16,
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

fn find_export(input: &dyn ExportInput) -> Option<&ExportSymbol> {
    input
        .exports()
        .iter()
        .find(|export| export.module.eq_ignore_ascii_case(MODULE) && export.symbol == SYMBOL)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SrpgStudioAdapter;

impl SrpgStudioAdapter {
    pub const fn name(self) -> &'static str {
        "SRPGStudio"
    }

    pub const fn module(self) -> &'static str {
        MODULE
    }

    pub const fn symbol(self) -> &'static str {
        SYMBOL
    }

    pub const fn config(self) -> HookConfig {
        HookConfig::srpg_studio()
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::File(FILE_EVIDENCE)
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
#[path = "../../tests/unit/engine/srpgstudio.rs"]
mod tests;
