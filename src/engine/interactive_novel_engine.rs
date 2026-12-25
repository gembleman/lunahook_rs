use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    EngineAdapter, ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::{re_sub_bytes, str_replace_bytes};

const SIG: &str = "68 68 01 00 00 b8 ?? ?? ?? ?? e8 ?? ?? ?? ?? 89 95 ?? ?? ?? ?? 8b 45 08 89 85 ?? ?? ?? ?? 33 db 8d 8d ?? ?? ?? ?? e8 ?? ?? ?? ?? 85 c0 0f 85 ?? ?? ?? ?? 8d 85 ?? ?? ?? ?? 50 53 8d 85 ?? ?? ?? ?? 50 b8 ?? ?? ?? ?? 50 8d 8d ?? ?? ?? ?? e8 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 8b f8 8b 47 04 a8 01";

#[derive(Debug)]
struct LruCache {
    capacity: usize,
    entries: Vec<Vec<u8>>,
}

impl LruCache {
    fn touch(&mut self, key: &[u8]) -> bool {
        if let Some(index) = self.entries.iter().position(|entry| entry == key) {
            let entry = self.entries.remove(index);
            self.entries.insert(0, entry);
            return true;
        }
        self.entries.insert(0, key.to_vec());
        while self.entries.len() > self.capacity {
            self.entries.pop();
        }
        false
    }
}

static CACHE: std::sync::Mutex<LruCache> = std::sync::Mutex::new(LruCache {
    capacity: 5,
    entries: Vec::new(),
});

pub fn interactive_novel_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes().to_vec();
    if all_ascii_bytes(&s) {
        buffer.clear();
        return;
    }
    let dup = CACHE
        .lock()
        .map(|mut cache| cache.touch(&s))
        .unwrap_or(false);
    if dup {
        buffer.clear();
        return;
    }
    let s = re_sub_bytes(&s, "owner = .*", "");
    let s = re_sub_bytes(&s, r".*[+-]\d+", "");
    let s = str_replace_bytes(&s, b"@", b"");
    buffer.assign_bytes(&s);
}

impl HookConfig {
    pub fn interactive_novel_engine() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "InteractiveNovelEngine",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8 | HookType::FULL_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(interactive_novel_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InteractiveNovelEngineAdapter;

impl InteractiveNovelEngineAdapter {
    pub const fn name(self) -> &'static str {
        "InteractiveNovelEngine"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = sig.find(&range.bytes) {
                let Some(address) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::interactive_novel_engine(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

impl EngineAdapter for InteractiveNovelEngineAdapter {
    type Candidate = HookCandidate;

    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn is_engine_certain(&self) -> bool {
        (*self).is_engine_certain()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn detect_with_scan(&self, input: &dyn ScanInput) -> Option<DetectionResult> {
        super::require_arch!(input, Architecture::X86, DetectionResult, option);
        let found = input.has_module("mscorwks.dll")
            && ranges_contain_utf16(input.readable_main_ranges(), "Interactive Novel Engine");
        Some(if found {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        })
    }

    fn discover(&self, input: &dyn ScanInput) -> DiscoveryResult {
        (*self).discover(input)
    }
}

fn ranges_contain_utf16(ranges: &[super::ScanRange], text: &str) -> bool {
    let mut needle = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        needle.extend_from_slice(&unit.to_le_bytes());
    }
    ranges
        .iter()
        .any(|range| memchr::memmem::find(&range.bytes, &needle).is_some())
}
#[cfg(test)]
#[path = "../../tests/unit/engine/interactive_novel_engine.rs"]
mod tests;
