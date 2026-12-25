use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const SIG: &str = "66 83 3D ?? ?? ?? ?? 00 74 ?? 8B 0D ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? B8 ?? ?? ?? ?? 66 29 50 FE 66 29 08 83 C0 0C 66 83 78 02 00 75 ?? 56 E8 ?? ?? ?? ?? 83 C4 04 66 83 3D ?? ?? ?? ?? 00 74 ?? 8B 0D ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? B8 ?? ?? ?? ?? 66 01 50 FE 66 01 08 83 C0 0C 66 83 78 02 00 75 ??";

impl HookConfig {
    pub fn takuyo() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TAKUYO",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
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
pub struct TakuyoAdapter;

impl TakuyoAdapter {
    pub const fn name(self) -> &'static str {
        "TAKUYO"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("voicedata*.arc"),
                FileEvidence::parse("voicedata*.bin"),
                FileEvidence::parse("sedata.arc"),
                FileEvidence::parse("sedata.bin"),
                FileEvidence::parse("BGMDATA.ARC"),
                FileEvidence::parse("BGMDATA.BIN"),
                FileEvidence::parse("bmpdata.arc"),
                FileEvidence::parse("bmpdata.bin"),
                FileEvidence::parse("sysdata.arc"),
                FileEvidence::parse("sysdata.bin"),
                FileEvidence::parse("scrdata.arc"),
                FileEvidence::parse("scrdata.bin"),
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
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) =
                    find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: function,
                    config: HookConfig::takuyo(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(TakuyoAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/takuyo.rs"]
mod tests;
