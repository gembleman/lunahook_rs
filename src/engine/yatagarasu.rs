use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_push_imm32_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils;
use crate::text::TextReadOptions;

const LEFT_LITERAL: &str = "3C 25 00";

const RIGHT_LITERAL: &str = "3C 76 6F 69 63 65 00";

pub fn yatagarasu_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_utf16();
    let s = stringutils::re_sub_utf16(&s, r"<%.*?>", "");
    let s = stringutils::re_sub_utf16(&s, r"<voice.*?>", "");
    let s = stringutils::re_sub_utf16(&s, r"<\\w+>", "");
    buffer.assign_utf16(&s);
}

impl HookConfig {
    fn yatagarasu() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Yatagarasu",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(yatagarasu_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct YatagarasuAdapter;

impl YatagarasuAdapter {
    pub const fn name(self) -> &'static str {
        "Yatagarasu"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::ResourceStr("Yatagarasu"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let left = BytePattern::must_parse(LEFT_LITERAL);
        let right = BytePattern::must_parse(RIGHT_LITERAL);
        for range in input.ranges() {
            let Some(left_off) = left.find(&range.bytes) else {
                continue;
            };
            let Some(left_addr) = range.base.checked_add(left_off) else {
                continue;
            };
            let Some(right_off) = right.find(&range.bytes) else {
                continue;
            };
            let Some(right_addr) = range.base.checked_add(right_off) else {
                continue;
            };

            let Some(push1) = find_push_imm32_in_range(
                range,
                left_addr,
                range.base,
                range.base + range.bytes.len(),
            ) else {
                continue;
            };
            let Some(push2) = find_push_imm32_in_range(
                range,
                right_addr,
                range.base,
                range.base + range.bytes.len(),
            ) else {
                continue;
            };

            let (Some(faddr1), Some(faddr2)) = (
                find_enclosing_aligned_function(range, push1, MAX_FUNCTION_SIZE),
                find_enclosing_aligned_function(range, push2, MAX_FUNCTION_SIZE),
            ) else {
                continue;
            };

            if faddr1 != faddr2 {
                continue;
            }
            return DiscoveryResult::Found(vec![HookCandidate {
                address: faddr1,
                config: HookConfig::yatagarasu(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(YatagarasuAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/yatagarasu.rs"]
mod tests;
