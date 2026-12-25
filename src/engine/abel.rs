use super::check::{CheckBy, FileEvidence, check, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::filters::FilterBuffer;
use crate::ithsys::search_pattern;
use crate::params::{HookParam, HookType};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

pub const SYSTEM_FILES: &[&str] = &["system", "system.dat"];

pub const NUMBERED_GLOB: &str = "*01";

pub const CHARACTER: [u8; 8] = [0x8a, 0xd4, 0x81, 0xc9, 0x00, 0xff, 0xff, 0xff];

const PUSH_WINDOW: usize = 0x100;

const PUSH_MINUS_ONE: u16 = 0xff6a;

pub fn abel_custom_check(input: &dyn DetectionInput) -> bool {
    let system_pair: Vec<FileEvidence> = SYSTEM_FILES
        .iter()
        .map(|p| FileEvidence::parse(p))
        .collect();
    check_file_all(input, &system_pair) || FileEvidence::parse(NUMBERED_GLOB).matches_any(input)
}

pub fn abel_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes() == b"\n" {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn abel() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Abel",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: TextReadMode::NullTerminated {
                        max_units: 16 * 1024,
                    },
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(abel_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = crate::engine::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AbelAdapter;

impl AbelAdapter {
    pub const fn name(self) -> &'static str {
        "Abel"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(abel_custom_check)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        for range in input.ranges() {
            if let Some(candidate) = insert_abel_hook(range) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

fn insert_abel_hook(range: &ScanRange) -> Option<HookCandidate> {
    let offset = search_pattern(&range.bytes, &CHARACTER);
    if offset == 0 {
        return None;
    }
    let match_addr = range.base.checked_add(offset)?;

    let stop = match_addr.wrapping_sub(PUSH_WINDOW);
    let mut j = match_addr;
    while j > stop {
        let Some(idx) = j.checked_sub(range.base) else {
            j = j.wrapping_sub(1);
            continue;
        };
        let Some(word) = range.bytes.get(idx..idx + 2) else {
            j = j.wrapping_sub(1);
            continue;
        };
        if u16::from_le_bytes([word[0], word[1]]) == PUSH_MINUS_ONE {
            return Some(HookCandidate {
                address: j,
                config: HookConfig::abel(),
            });
        }
        j = j.wrapping_sub(1);
    }
    None
}

super::impl_engine_adapter!(AbelAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/abel.rs"]
mod tests;
