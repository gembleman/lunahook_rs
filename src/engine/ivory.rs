use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG: &str =
    "56 8b 74 24 08 57 8b f9 8a 06 84 c0 74 ?? a8 80 74 0f 6a 02 56 8b cf e8 ?? ?? ?? ?? 83 c6 02";

pub fn th3_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes() == b"\x81\x75\x81\x76" {
        buffer.assign_bytes(b"\x81\x75");
    }
}

impl HookConfig {
    pub fn th3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TH3",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(th3_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IvoryAdapter;

impl IvoryAdapter {
    pub const fn name(self) -> &'static str {
        "ivory"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        use super::check::FileEvidence;
        if super::check::check_file_all(
            input,
            &[
                FileEvidence::parse("BG/*.sg"),
                FileEvidence::parse("CHR/*.sg"),
                FileEvidence::parse("MAP/*.sg"),
                FileEvidence::parse("PARTS/*.sg"),
                FileEvidence::parse("MUSIC/*.px"),
                FileEvidence::parse("SE/*.px"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + offset,
                    config: HookConfig::th3(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(IvoryAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/ivory.rs"]
mod tests;
