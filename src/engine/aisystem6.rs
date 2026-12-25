use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_xref_reverse_check_call_op,
};

const ENCLOSING_RANGE: usize = MAX_FUNCTION_SIZE;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const FILE_EVIDENCE: &[&str] = &[
    "script.arc",
    "sequence.arc",
    "mask.arc",
    "bitmap.arc",
    "flag0000",
];

const SIG_AISYSTEM6: &str = "66 8b 01 f7 dd 1b ed 83 c5 02 d1 eb 0f af dd 66 3d 81 93";

const XREF_WINDOW: usize = 0x1000;

impl HookConfig {
    pub fn aisystem6() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Aisystem6",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(aisystem6_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn aisystem6_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    crate::filters::string_char_replacer_bytes(buffer, &[0x81, 0x93], b'\n');
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Aisystem6Adapter;

impl Aisystem6Adapter {
    pub const fn name(self) -> &'static str {
        "Aisystem6"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::FileAll(FILE_EVIDENCE), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG_AISYSTEM6);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = sig.find(&range.bytes) else {
                continue;
            };
            let match_addr = range.base + offset;

            let Some(enclosing) =
                find_enclosing_aligned_function(range, match_addr, ENCLOSING_RANGE)
            else {
                continue;
            };

            let xrefs = find_xref_reverse_check_call_op(range, enclosing, 0xe8);
            let xrefs: Vec<usize> = xrefs
                .into_iter()
                .filter(|x| {
                    *x >= enclosing.saturating_sub(XREF_WINDOW)
                        && *x <= enclosing.saturating_add(XREF_WINDOW)
                })
                .collect();
            if xrefs.len() != 1 {
                continue;
            }
            let Some(caller) = find_enclosing_aligned_function(range, xrefs[0], ENCLOSING_RANGE)
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: caller,
                config: HookConfig::aisystem6(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(Aisystem6Adapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/aisystem6.rs"]
mod tests;
