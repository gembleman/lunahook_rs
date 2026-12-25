use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::end_with_bytes;
use crate::text::TextReadOptions;

const GATE_FILES: &[&str] = &[
    "r2/r2.exe",
    "dat/snd*.arc",
    "dat/res*.arc",
    "dat/tex*.arc",
    "dat/txt*.arc",
];

const SIG: &str = "8B 44 24 28 C7 84 24 E8 05 00 00 02 00 00 00 85 C0 75 05 B8 40 A5 59 00 8B 4C 24 2C 80 7C 08 FF 5C 75 21 8D 41 FF 3B C1";

const HOOK_OFFSET: usize = 24;

pub fn mixwillsoft_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if end_with_bytes(buffer.as_bytes(), b"/") {
        buffer.retain_range(0..buffer.len() - 1);
    }
}

impl HookConfig {
    pub fn mixwillsoft() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "MixwillSoft",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(mixwillsoft_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MixwillSoftAdapter;

impl MixwillSoftAdapter {
    pub const fn name(self) -> &'static str {
        "MixwillSoft"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = GATE_FILES.iter().map(|p| FileEvidence::parse(p)).collect();
        if check_file_all(input, &files) {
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
                let Some(hook) = addr.checked_add(HOOK_OFFSET) else {
                    continue;
                };
                if hook < range.base || hook >= range.base + range.bytes.len() {
                    continue;
                }
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: hook,
                    config: HookConfig::mixwillsoft(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(MixwillSoftAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/mixwillsoft.rs"]
mod tests;
