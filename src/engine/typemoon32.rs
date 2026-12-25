use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::engine::scan::MAX_FUNCTION_SIZE;
use crate::filters::{FilterBuffer, char_filter_bytes};
use crate::params::{HookParam, HookType};

use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};

pub const TYPEMOON32_EVIDENCE: &[&str] = &["data0*.p", "0*.p"];

const TYPEMOON_SIG: &str = "8a 03 3c 5c 0f 84 ?? ?? ?? ?? 3c 0d 75 ?? 83 7c 24 14 01 75 ??";

fn read_x86_stack_u32(context: &HookContext, slot: usize) -> u32 {
    crate::engine::safe_read::u32((context.stack as usize).wrapping_add(slot * 4)).unwrap_or(0)
}

fn read_c_string(ptr: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE)
}

pub fn typemoon_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let str_ptr = read_x86_stack_u32(context, 4) as usize;
    let bytes = read_c_string(str_ptr);

    let end = crate::stringutils::mask_shiftjis_trail_bytes(&bytes)
        .iter()
        .position(|&b| b == b'\\')
        .unwrap_or(bytes.len());

    buffer.assign_bytes(&bytes[..end]);
    char_filter_bytes(buffer, b'\n');
}

impl HookConfig {
    pub fn typemoon32() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TYPEMOON",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(typemoon_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Typemoon32Adapter;

impl Typemoon32Adapter {
    pub const fn name(self) -> &'static str {
        "TYPEMOON"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(TYPEMOON32_EVIDENCE)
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
        let pattern = BytePattern::must_parse(TYPEMOON_SIG);
        for range in input.ranges() {
            let Some(offset) = pattern.find(&range.bytes) else {
                continue;
            };
            let Some(match_addr) = range.base.checked_add(offset) else {
                continue;
            };

            let Some(addr) =
                super::scan::find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config: HookConfig::typemoon32(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(Typemoon32Adapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/typemoon32.rs"]
mod tests;
