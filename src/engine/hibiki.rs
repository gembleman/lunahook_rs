use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{
    FilterBuffer, char_filter_utf16, string_char_replacer_utf16, string_filter_between_utf16,
    string_filter_utf16,
};
use crate::params::{HookParam, HookType};

const SIG_EXTRA: &str = "83 FF 20 0F 84 ?? ?? ?? ?? 81 FF 00 30 00 00 0F 84 ?? ?? ?? ??";
const SIG_YANE: &str = "83 F9 08 8D 45 0C 8D 4D BC 0F 43 C2 0F B7 04 70";

pub fn yanesdk_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::Mutex;
    static PREV: Mutex<Option<Vec<u16>>> = Mutex::new(None);

    if buffer.is_empty() {
        return;
    }
    let units = buffer.as_utf16();

    {
        let mut prev = PREV.lock().expect("hibiki filter mutex");
        if prev.as_ref().is_some_and(|p| **p == *units) {
            buffer.clear();
            return;
        }
        *prev = Some(units.into_owned());
    }

    string_char_replacer_utf16(buffer, &[0x5B, 0x72, 0x5D], 0x20);

    string_filter_utf16(buffer, &[0x5B, 0x6E, 0x70, 0x5D]);

    string_filter_between_utf16(buffer, &[0x27], &[0x5D]);

    char_filter_utf16(buffer, 0x5B);
    char_filter_utf16(buffer, 0x5D);
}

impl HookConfig {
    pub fn hibiki_extra() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "hibiki_extra",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn yanesdk() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "YaneSDK",
            hook_type: HookType::CODEC_UTF16
                .union(HookType::USING_STRING)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(yanesdk_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HibikiAdapter;

impl HibikiAdapter {
    pub const fn name(self) -> &'static str {
        "hibiki"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("arc/*.dat").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();

        let pat_extra = BytePattern::must_parse(SIG_EXTRA);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_extra.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(func) = find_enclosing_aligned_function(range, addr, 0x800) {
                    candidates.push(HookCandidate {
                        address: func,
                        config: HookConfig::hibiki_extra(),
                    });
                }
            }
        }

        let pat_yane = BytePattern::must_parse(SIG_YANE);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_yane.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::yanesdk(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(HibikiAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/hibiki.rs"]
mod tests;
