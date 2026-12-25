use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_bytes, string_filter_bytes};
use crate::params::{HookParam, HookType};

const SIG_2: &str =
    "8B 4E 18 83 F9 10 53 8D 5E 04 72 04 8B 13 EB 02 8B D3 83 F9 10 72 04 8B 0B EB 02";

fn read_u32_at(addr: usize) -> Option<u32> {
    crate::engine::safe_read::u32(addr)
}

pub fn teething_ring2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let this = context.ecx;
    #[cfg(target_arch = "x86_64")]
    let this = context.rcx;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let this = 0usize;

    if this == 0 {
        return;
    }

    let capacity = read_u32_at(this.wrapping_add(6 * 4));
    let Some(capacity) = capacity else {
        return;
    };
    let base_ptr = if (capacity as usize) < 0x10 {
        this.wrapping_add(4)
    } else {
        read_u32_at(this.wrapping_add(4)).unwrap_or(0) as usize
    };

    let a2 = unsafe { context.read_stack_slot(1) }.unwrap_or(0);

    *split = Some(this);

    let text_addr = base_ptr.wrapping_add(a2);
    if text_addr == 0 {
        return;
    }
    let bytes = read_cstr(text_addr, 4096);
    if bytes.is_empty() {
        return;
    }
    buffer.assign_bytes(&bytes);
}

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

pub fn teething_ring2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if all_ascii_bytes(buffer.as_bytes()) {
        buffer.clear();
        return;
    }

    string_filter_bytes(buffer, b"#F");

    let mut bytes = buffer.as_bytes().to_vec();
    loop {
        let start = bytes
            .windows(2)
            .position(|w| w == *b"#<")
            .or_else(|| bytes.windows(3).position(|w| w[0] == b'#' && w[1] == b'<'));
        let Some(start) = start else { break };
        let Some(end_rel) = bytes[start..].iter().position(|&b| b == b'>') else {
            break;
        };
        let end = start + end_rel;
        bytes.drain(start..=end);
    }
    buffer.assign_bytes(&bytes);
}

impl HookConfig {
    pub fn teething_ring2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TeethingRing",
            hook_type: HookType::USING_STRING
                .union(HookType::NO_CONTEXT)
                .union(HookType::FULL_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(teething_ring2_filter),
            text_fun: Some(teething_ring2_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TeethingRingAdapter;

impl TeethingRingAdapter {
    pub const fn name(self) -> &'static str {
        "TeethingRing"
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
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG_2);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(func) = find_enclosing_aligned_function(range, addr, 0x800) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: func,
                    config: HookConfig::teething_ring2(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(TeethingRingAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/teethingring.rs"]
mod tests;
