use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_iat_call_or_mov, find_import_entry,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::filters::{FilterBuffer, char_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub const FONT_MODULE: &str = "kernel32.dll";
pub const FONT_SYMBOL: &str = "CreateFontIndirectA";

pub const VIDEO_MODULE: &str = "video.dll";

impl HookConfig {
    fn smartadv() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SmartAdv",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(smartadv_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn smartadv_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_filter_bytes(buffer, b'\n');
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SmartadvAdapter;

impl SmartadvAdapter {
    pub const fn name(self) -> &'static str {
        "SmartAdv"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        create_font: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(create_font) = create_font else {
            return DiscoveryResult::NoMatch;
        };
        let video_ranges: Vec<ScanRange> = input
            .ranges()
            .iter()
            .filter(|r| r.is_module(VIDEO_MODULE))
            .cloned()
            .collect();
        let Some(video_base) = video_ranges.iter().find_map(|r| r.module_base()) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(create_font) = find_import_entry(&video_ranges, video_base, create_font) else {
            return DiscoveryResult::NoMatch;
        };
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(call) = find_iat_call_or_mov(range, create_font, None) else {
                continue;
            };

            let Some(enclosing) = find_enclosing_aligned_function(range, call, MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: enclosing,
                config: HookConfig::smartadv(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

impl SmartadvAdapter {
    pub fn detect_with_scan(self, input: &dyn ScanInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let modules = input.has_module("smartadv.dll")
            && input.has_module("video.dll")
            && input.has_module("NSL.dll");
        let mut needle = Vec::new();
        for unit in "Scenario Script Engine".encode_utf16() {
            needle.extend_from_slice(&unit.to_le_bytes());
        }
        let resource = input.ranges().iter().any(|range| {
            range.is_module("smartadv.dll") && memchr::memmem::find(&range.bytes, &needle).is_some()
        });
        if modules && resource {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/smartadv.rs"]
mod tests;
