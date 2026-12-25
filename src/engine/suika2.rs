use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ExportSymbol,
};
use crate::params::HookType;

const MODULE: &str = "msvcrt.dll";

const SYMBOL: &str = "_strdup";

const FILE_EVIDENCE: &[&str] = &["suika.exe", "conf/config.txt"];

impl HookConfig {
    pub const fn suika2() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Suika2_msvcrt",
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF8),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rcx),
                SourceEncoding::Utf8,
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
pub struct Suika2Adapter;

impl Suika2Adapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "Suika2_msvcrt"
    }

    pub const fn module(self) -> &'static str {
        MODULE
    }

    pub const fn symbol(self) -> &'static str {
        SYMBOL
    }

    pub const fn config(self) -> HookConfig {
        HookConfig::suika2()
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(FILE_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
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
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        match find_export(input) {
            Some(export) => DiscoveryResult::Found(vec![HookCandidate {
                address: export.address,
                config: self.config(),
            }]),
            None => DiscoveryResult::NoMatch,
        }
    }

    pub fn extraction_spec(self) -> ExtractionSpec {
        self.config().extraction
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/suika2.rs"]
mod tests;
