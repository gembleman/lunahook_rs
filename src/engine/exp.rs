use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG: &str = "55 8B EC 8B 45 08 83 EC 08 85 C0 0F 84 ?? ?? ?? ?? 83 7D 10 00 0F 84 ?? ?? ?? ?? 8B 10 8B 45 0C 53 56 C7 45 F8 00 00 00 00 89 45 FC 57 8D 49 00 8A 0A";

const VNR_TEXT_CAPACITY: usize = 1500;

pub fn exp_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static LASTTEXT: AtomicUsize = AtomicUsize::new(0);

    let Some(arg1) = (unsafe { context.read_stack_slot(1) }) else {
        return;
    };
    let Some(arg3) = (unsafe { context.read_stack_slot(3) }) else {
        return;
    };

    if arg1 == 0 || arg3 == 0 {
        return;
    }
    let Some(text) = crate::engine::safe_read::u32(arg1).map(|value| value as usize) else {
        return;
    };

    if text == 0 {
        return;
    }
    let lasttext = LASTTEXT.load(Ordering::Relaxed);

    let subtext = text > lasttext && text < lasttext + VNR_TEXT_CAPACITY;
    if subtext {
        return;
    }
    LASTTEXT.store(text, Ordering::Relaxed);

    let out = crate::engine::safe_read::c_string(text, 4096);
    buffer.assign_bytes(&out);

    *split = unsafe { context.read_stack_slot(7) };
}

impl HookConfig {
    pub fn exp() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EXP",
            hook_type: HookType::NO_CONTEXT | HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(exp_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExpAdapter;

impl ExpAdapter {
    pub const fn name(self) -> &'static str {
        "EXP"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("model\\*.hed").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let window = range.bytes.len().min(X64_MAX_REL_ADDR);
            if let Some(offset) = pat.find(&range.bytes[..window]) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::exp(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ExpAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/exp.rs"]
mod tests;
