use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::filters::{FilterBuffer, all_ascii_utf16};
use crate::params::{HookParam, HookType};
use std::collections::VecDeque;
use std::sync::Mutex;

pub const THLABYRINTH3_OFFSET: usize = 0x26908a0;

#[derive(Debug)]
struct LruSet {
    capacity: usize,
    entries: VecDeque<Vec<u16>>,
}

impl LruSet {
    fn touch(&mut self, key: &[u16]) -> bool {
        if let Some(index) = self.entries.iter().position(|entry| entry == key) {
            let entry = self.entries.remove(index).expect("position exists");
            self.entries.push_front(entry);
            return true;
        }
        self.entries.push_front(key.to_vec());
        while self.entries.len() > self.capacity {
            self.entries.pop_back();
        }
        false
    }
}

static LAST: Mutex<LruSet> = Mutex::new(LruSet {
    capacity: 10,
    entries: VecDeque::new(),
});

pub fn thlabyrinth3_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    if all_ascii_utf16(&units) {
        buffer.clear();
        return;
    }
    let mut last = LAST.lock().expect("THLabyrinth3 filter lock poisoned");
    if last.touch(&units) {
        buffer.clear();
    }
}

impl HookConfig {
    const fn thlabyrinth3() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "THLabyrinth3",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::USING_SPLIT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),

            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Rdx),
                indirect: None,
            }),
            filter: Some(thlabyrinth3_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ThLabyrinth3Adapter;

impl ThLabyrinth3Adapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "THLabyrinth3"
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(&["Content/bgm1.dxa", "Content/img1.dxa", "Content/se1.dxa"])
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        for range in input.ranges() {
            let address = match range.base.checked_add(THLABYRINTH3_OFFSET) {
                Some(address) => address,
                None => continue,
            };
            if address < range.base || address >= range.base + range.bytes.len() {
                continue;
            }
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::thlabyrinth3(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ThLabyrinth3Adapter);

#[cfg(test)]
#[path = "../../tests/unit/engine/thlabyrinth3.rs"]
mod tests;
