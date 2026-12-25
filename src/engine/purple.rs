use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_caller_address;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ScanInput,
};
use crate::params::HookType;

pub const GDI32_MODULE: &str = "gdi32.dll";
pub const GET_GLYPH_OUTLINE_A_SYMBOL: &str = "GetGlyphOutlineA";
pub const TEXT_OUT_A_SYMBOL: &str = "TextOutA";

impl HookConfig {
    pub fn purple() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Purple",
            hook_type: HookType::USING_STRING,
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

    pub fn purple2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Purple2",
            hook_type: HookType::DATA_INDIRECT | HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 0 },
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
pub struct PurpleAdapter;

impl PurpleAdapter {
    pub const fn name(self) -> &'static str {
        "Purple"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("WAIT.TAM").matches_any(input)
                && FileEvidence::parse("data.hed").matches_any(input)
                && FileEvidence::parse("data.dat").matches_any(input)
        })
    }

    pub fn required_exports() -> &'static [(&'static str, &'static str)] {
        &[(GDI32_MODULE, GET_GLYPH_OUTLINE_A_SYMBOL)]
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let has_wait = FileEvidence::parse("WAIT.TAM").matches_any(input);
        let has_hed = FileEvidence::parse("data.hed").matches_any(input);
        let has_dat = FileEvidence::parse("data.dat").matches_any(input);

        if has_wait && has_hed && has_dat {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        exports: &dyn ExportInput,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let target = exports.exports().iter().find(|e| {
            e.symbol == GET_GLYPH_OUTLINE_A_SYMBOL && e.module.eq_ignore_ascii_case(GDI32_MODULE)
        });

        if let Some(target) = target {
            for range in input.ranges().iter().filter(|r| r.executable) {
                if let Some(call_addr) = find_caller_address(
                    (range, input.readable_main_ranges()),
                    Architecture::X86,
                    target.address,
                    0xec8b55,
                    0x100,
                    0,
                ) {
                    candidates.push(HookCandidate {
                        address: call_addr,
                        config: HookConfig::purple(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Purple2Adapter;

impl Purple2Adapter {
    pub const fn name(self) -> &'static str {
        "Purple2"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("misc/*.pk").matches_any(input)
                && FileEvidence::parse("music/*.px").matches_any(input)
        })
    }

    pub fn required_exports() -> &'static [(&'static str, &'static str)] {
        &[(GDI32_MODULE, TEXT_OUT_A_SYMBOL)]
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let has_pk = FileEvidence::parse("misc/*.pk").matches_any(input);
        let has_px = FileEvidence::parse("music/*.px").matches_any(input);

        if has_pk && has_px {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        exports: &dyn ExportInput,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let target = exports
            .exports()
            .iter()
            .find(|e| e.symbol == TEXT_OUT_A_SYMBOL && e.module.eq_ignore_ascii_case(GDI32_MODULE));

        if let Some(target) = target {
            for range in input.ranges().iter().filter(|r| r.executable) {
                if let Some(hook_addr) = find_caller_address(
                    (range, input.readable_main_ranges()),
                    Architecture::X86,
                    target.address,
                    0x90909090,
                    0x100,
                    0,
                )
                .and_then(|addr| addr.checked_add(4))
                {
                    candidates.push(HookCandidate {
                        address: hook_addr,
                        config: HookConfig::purple2(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/purple.rs"]
mod tests;
