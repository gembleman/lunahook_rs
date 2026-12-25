use super::check::{CheckBy, check};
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
use crate::params::HookParam;
use crate::params::HookType;
use crate::text::TextReadOptions;

const FLASH10_SIG: &str = "8B 4C 24 0C 53 55 56 57 33 FF 85 C9 0F 84";

const FLASH11_SIG: &str = "55 8B EC 51 51 8B 45 10 53 8B D9 89 43 08 8A 45 0C";

pub fn adobe_flash_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    if units.iter().all(|&u| u & 0xff00 == 0) {
        buffer.clear();
    }
}

impl HookConfig {
    fn adobe_flash10() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Adobe Flash 10",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(adobe_flash_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn adobe_flash11() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Adobe Flash 11",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdobeFlash10Adapter;

impl AdobeFlash10Adapter {
    pub const fn name(self) -> &'static str {
        "AdobeFlash10"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::ResourceStr("Adobe Flash Player 10"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig10 = BytePattern::must_parse(FLASH10_SIG);
        let sig11 = BytePattern::must_parse(FLASH11_SIG);
        let mut flash10: Option<usize> = None;
        let mut flash11: Option<usize> = None;
        for range in input.ranges().iter().filter(|r| r.executable) {
            if flash10.is_none()
                && let Some(offset) = sig10.find(&range.bytes)
            {
                flash10 = range.base.checked_add(offset);
            }
            if flash11.is_none()
                && let Some(offset) = sig11.find(&range.bytes)
            {
                flash11 = range.base.checked_add(offset);
            }
        }
        let mut candidates = Vec::new();
        if let Some(address) = flash10 {
            candidates.push(HookCandidate {
                address,
                config: HookConfig::adobe_flash10(),
            });
        }
        if let Some(address) = flash11 {
            candidates.push(HookCandidate {
                address,
                config: HookConfig::adobe_flash11(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(AdobeFlash10Adapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/adobe_flash10.rs"]
mod tests;
