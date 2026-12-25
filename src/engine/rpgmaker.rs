use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_ansi;
use crate::text::TextReadOptions;

const SIG: &str = "81 F9 FF FF FF 7F ?? ?? B9 FF FF FF 7F ?? ?? 8B C2 D1 E8 89 45 0C B8 FF FF FF 7F 2B 45 0C 3B D0 ?? ?? B9 FF FF FF 7F";

const ENCLOSING_WINDOW: usize = 0x100;

pub fn rpgmaker_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let result = buffer.as_bytes();
    if all_ascii_bytes(result) {
        buffer.clear();
        return;
    }
    let out = re_sub_ansi(result, hp, r"@c\[\](.*?)@c\[\]", Some(1));
    buffer.assign_bytes(&out);
}

impl HookConfig {
    pub fn rpgmaker() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "RPGMaker",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::length(4096),
                indirect: Indirection::Direct,
                length_offset: std::num::NonZeroI16::new(2),
                padding: 0,
            },
            split: None,
            filter: Some(rpgmaker_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RpgMakerAdapter;

impl RpgMakerAdapter {
    pub const fn name(self) -> &'static str {
        "RPGMaker"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check_file_all(
            input,
            &[
                FileEvidence::parse("data/game.dat"),
                FileEvidence::parse("data/psl.dat"),
                FileEvidence::parse("data/scenario.dat"),
                FileEvidence::parse("data/system.dat"),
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
                let Some(function) = find_enclosing_aligned_function(range, addr, ENCLOSING_WINDOW)
                else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: function,
                    config: HookConfig::rpgmaker(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(RpgMakerAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/rpgmaker.rs"]
mod tests;
