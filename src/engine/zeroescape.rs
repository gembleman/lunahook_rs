use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{find_enclosing_aligned_function, find_push_imm32_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils;
use crate::text::TextReadOptions;
use std::sync::Mutex;

const FILE_EVIDENCE: &str = "ze*_data*.bin";

const LITERAL: &str = "5B 00 25 00 64 00 5D 00 20 00 25 00 73 00 00 00";

const ENCLOSING_RANGE: usize = 0x80;

const SIG: &str = "55 8B EC 83 EC 20 53 57 33 DB 8D 7D E4 6A 07 33 C0 89 5D E0 59 F3 AB 39 45 0C 75 15 E8 ?? ?? ?? ?? C7 00 16 00 00 00 E8 ?? ?? ?? ?? 83 C8 FF EB ??";

pub fn ze2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static COUNTER: Mutex<u32> = Mutex::new(0);
    let mut c = COUNTER.lock().expect("ZeroEscape ze2 filter mutex");

    *c = c.wrapping_add(1);
    if c.is_multiple_of(2) {
        buffer.clear();
        return;
    }
    let s = buffer.as_bytes();
    let s = stringutils::re_sub_bytes(s, r"\[.*?\]", "");
    let s = stringutils::re_sub_bytes(&s, r"<\w>", "");
    let s = stringutils::re_sub_bytes(&s, r"\n", "");
    buffer.assign_bytes(&s);
}

pub fn ze1_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes();
    let s = stringutils::re_sub_bytes(s, r"\x87\x53[a-z0-9]*", "");
    let s = stringutils::re_sub_bytes(&s, r"\x81\xa5", "");
    buffer.assign_bytes(&s);
}

impl HookConfig {
    fn zeroescape_ze2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ZeroEscape",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8 | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(ze2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn zeroescape_ze1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ZeroEscape",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(ze1_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ZeroEscapeAdapter;

impl ZeroEscapeAdapter {
    pub const fn name(self) -> &'static str {
        "ZeroEscape"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse(FILE_EVIDENCE).matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        if let Some(found) = self.ze2_in_ranges(input) {
            return found;
        }
        self.ze1_in_ranges(input)
    }

    fn ze2_in_ranges(&self, input: &dyn ScanInput) -> Option<DiscoveryResult> {
        let literal = BytePattern::must_parse(LITERAL);
        for range in input.ranges() {
            let Some(lit_off) = literal.find(&range.bytes) else {
                continue;
            };
            let Some(lit_addr) = range.base.checked_add(lit_off) else {
                continue;
            };

            let Some(push) = find_push_imm32_in_range(
                range,
                lit_addr,
                range.base,
                range.base + range.bytes.len(),
            ) else {
                continue;
            };

            let Some(faddr) = find_enclosing_aligned_function(range, push, ENCLOSING_RANGE) else {
                continue;
            };
            return Some(DiscoveryResult::Found(vec![HookCandidate {
                address: faddr,
                config: HookConfig::zeroescape_ze2(),
            }]));
        }
        None
    }

    fn ze1_in_ranges(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(off) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(off) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config: HookConfig::zeroescape_ze1(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ZeroEscapeAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/zeroescape.rs"]
mod tests;
