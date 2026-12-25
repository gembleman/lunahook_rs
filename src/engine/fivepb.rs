use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, LengthOffset,
    SourceEncoding, SplitSpec, StackSlot, X64StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ExportSymbol, ScanEvidence, ScanInput, ScanRange,
};
use crate::filters::{FilterBuffer, string_replacer_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

impl HookConfig {
    const fn fivepb_strncat() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "strncat",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X64(X64StackSlot(2))),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(16 * 1024),
                indirect: Indirection::Direct,

                length_offset: Some(LengthOffset::new(3).expect("3 is non-zero")),
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X64(X64StackSlot(1))),
                indirect: None,
            }),
            filter: Some(fivepb_strncat_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn fivepb_strncat_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_replacer_bytes(buffer, b"%N", b"\n");
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FivePbAdapter;

impl FivePbAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "strncat"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(&["data\\*.cpk", "*.cpk", "*.mpk", "data\\*.mpk"])
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_full(self, scan: &dyn ScanInput, input: &dyn ExportInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);

        let mages = super::mages::mages_x64(scan);
        if !mages.is_empty() {
            return DiscoveryResult::Found(mages);
        }
        for export in input.exports() {
            if is_ucrtbase_strncat(export) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: export.address,
                    config: HookConfig::fivepb_strncat(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover(self, input: &dyn ExportInput) -> DiscoveryResult {
        let scan = ScanEvidence::new(input.architecture(), [] as [ScanRange; 0]);
        self.discover_full(&scan, input)
    }
}

fn is_ucrtbase_strncat(export: &ExportSymbol) -> bool {
    export.module.eq_ignore_ascii_case("ucrtbase.dll") && export.symbol == "strncat"
}
#[cfg(test)]
#[path = "../../tests/unit/engine/fivepb.rs"]
mod tests;
