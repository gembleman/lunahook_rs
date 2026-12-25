use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, LengthOffset,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG_A: &str =
    "50 51 52 57 ff d6 83 c4 10 8b 4d ?? 89 c6 31 e9 e8 ?? ?? ?? ?? 89 f0 83 c4 18 5e 5f 5d c3";

const SIG_B: &str =
    "51 57 52 50 ff d6 83 c4 10 8b 4d ?? 89 c6 31 e9 e8 ?? ?? ?? ?? 89 f0 83 c4 18 5e 5f 5b 5d c3";

const ADDR_OFFSET: usize = 4;

pub fn cef_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static LAST: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let units = buffer.as_utf16();
    let dup = LAST.lock().map(|last| **last == *units).unwrap_or(false);
    if dup {
        buffer.clear();
        return;
    }
    if let Ok(mut last) = LAST.lock() {
        *last = units.into_owned();
    }
}

impl HookConfig {
    pub fn cef() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "libcef",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(64 * 1024),
                indirect: Indirection::Direct,
                length_offset: Some(LengthOffset::new(2).expect("nonzero")),
                padding: 0,
            },
            split: None,
            filter: Some(cef_filter),
            text_fun: None,
            line_separator: &[b'<' as u16, b'b' as u16, b'r' as u16],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CefAdapter;

impl CefAdapter {
    pub const fn name(self) -> &'static str {
        "cef"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig_a = BytePattern::must_parse(SIG_A);
        let sig_b = BytePattern::must_parse(SIG_B);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for sig in [&sig_a, &sig_b] {
                let mut offset = 0usize;
                while let Some(found) = sig.find(&range.bytes[offset..]) {
                    let abs = offset + found;
                    offset = abs + 1;
                    let Some(address) = range.base.checked_add(abs + ADDR_OFFSET) else {
                        continue;
                    };
                    candidates.push(HookCandidate {
                        address,
                        config: HookConfig::cef(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(CefAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/cef.rs"]
mod tests;
