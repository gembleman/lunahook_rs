use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes, string_replacer_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG: &str = "8b be ?? ?? 00 00 80 3c 07 00 8d 1c 07 75 ?? 8b ce e8 ?? ?? ?? ??";

pub fn onscripter_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::Mutex;
    static LAST: Mutex<Option<Vec<u8>>> = Mutex::new(None);

    let bytes = buffer.as_bytes().to_vec();

    let mut last = LAST.lock().expect("Onscripter filter mutex");
    if last.as_ref() == Some(&bytes) {
        buffer.clear();
        return;
    }
    *last = Some(bytes);

    let mut buf = std::mem::take(buffer);
    string_filter_bytes(&mut buf, b"@");
    string_filter_bytes(&mut buf, b"\\");
    string_replacer_bytes(&mut buf, b"_", b"\n");
    string_filter_bytes(&mut buf, b"/");
    *buffer = buf;
}

impl HookConfig {
    pub fn onscripter() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "onscripter",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(onscripter_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OnscripterAdapter;

impl OnscripterAdapter {
    pub const fn name(self) -> &'static str {
        "onscripter"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if super::check::check_file_any(input, &[super::check::FileEvidence::parse("arc.nsa")]) {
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
                    config: HookConfig::onscripter(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(OnscripterAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/onscripter.rs"]
mod tests;
