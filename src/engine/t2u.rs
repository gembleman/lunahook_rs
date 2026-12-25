use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub const TEXT_OUT_MODULE: &str = "gdi32.dll";
pub const TEXT_OUT_SYMBOL: &str = "TextOutA";

const GATE_FILES: &[&str] = &["*.zbm", "scene00.bdt", "*.dat", "*.Snn"];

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

pub fn t2u_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let bytes = buffer.as_bytes();
    let mut cache = CACHE.lock().expect("T2U filter lock poisoned");
    if cache.touch(bytes) {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn t2u() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "T2U",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(t2u_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct T2UAdapter;

impl T2UAdapter {
    pub const fn name(self) -> &'static str {
        "T2U"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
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

    pub fn discover_with_export(
        self,
        _input: &dyn ScanInput,
        text_out: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(_input, Architecture::X86, DiscoveryResult);
        let Some(addr) = text_out else {
            return DiscoveryResult::NoMatch;
        };
        DiscoveryResult::Found(vec![HookCandidate {
            address: addr,
            config: HookConfig::t2u(),
        }])
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/t2u.rs"]
mod tests;
