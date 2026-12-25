use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::HookParam;
use crate::params::HookType;
use crate::stringutils;
use crate::text::TextReadOptions;

const FILE_EVIDENCE: [&str; 3] = [
    "DATA/text/*.lst",
    "DATA/STORY/SCRIPT/*.PAC",
    "DATA/STORY/image/*.HIP",
];

const SIG: &str = "6A 00 6A 00 6A 00 6A 00 6A 00 6A 00 6A 00 8D ?? ?? 51 6A 01 6A 00 6A 00 6A 00 6A 00 6A FF 8D ?? ?? 52 8D ?? ?? 50 8D ?? ?? 51 BA 1C 00 00 00 6B D2 00 8B ?? ?? 8D ?? ?? ?? 51 51 F3 ?? ?? ?? ?? F3 ?? ?? ?? ?? 68 00 04 00 00 8D ?? ?? ?? ?? ?? 52 6A 00 8B ?? ?? 50 B9 1C 00 00 00 6B C9 00 8B ?? ?? 8D ?? ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? 50 E8";

fn read_u16_string(ptr: usize) -> Vec<u16> {
    crate::engine::safe_read::wide_string(ptr, 4096)
}

pub fn arc_system_works_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let ptr = unsafe { *context.stack.add(1) };
    let units = read_u16_string(ptr);
    if units.is_empty() {
        return;
    }
    buffer.assign_utf16(&units);
}

pub fn arc_system_works_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    let result = stringutils::re_sub_utf16(&units, r"<ruby>(.*?)<.*?/ruby>", "$1");
    buffer.assign_utf16(&result);
}

impl HookConfig {
    fn arc_system_works() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ArcSystemWorks",
            hook_type: HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::NO_CONTEXT
                | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(arc_system_works_filter),
            text_fun: Some(arc_system_works_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArcSystemWorksAdapter;

impl ArcSystemWorksAdapter {
    pub const fn name(self) -> &'static str {
        "ArcSystemWorks"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = FILE_EVIDENCE
            .iter()
            .map(|p| FileEvidence::parse(p))
            .collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(start) = range.base.checked_add(offset) else {
                continue;
            };

            let Some(address) = start.checked_add(sig.bytes().len() - 1) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::arc_system_works(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ArcSystemWorksAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/arc_system_works.rs"]
mod tests;
