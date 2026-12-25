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
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG: &str = "8A 14 02 88 14 06 40 3B C3";

const ADDR_OFFSET: usize = 3;

pub fn focaslens_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let edx = context.edx as u32;
    #[cfg(target_arch = "x86_64")]
    let edx = context.rdx as u32;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let edx = 0u32;

    let addr = edx as usize;
    if addr == 0 {
        return;
    }
    let Some(ch) = crate::engine::safe_read::u8(addr) else {
        return;
    };
    if ch == 0 {
        return;
    }
    buffer.assign_bytes(&[ch]);
    *split = Some(crate::engine::pipeline::FIXED_SPLIT_VALUE);
}

impl HookConfig {
    pub fn focaslens() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "FocasLens",
            hook_type: HookType::USING_STRING
                .union(HookType::USING_SPLIT)
                .union(HookType::FIXING_SPLIT)
                .union(HookType::NO_CONTEXT),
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
            text_fun: Some(focaslens_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FocasLensAdapter;

impl FocasLensAdapter {
    pub const fn name(self) -> &'static str {
        "FocasLens"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("dat\\*.arc").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: addr.wrapping_add(ADDR_OFFSET),
                    config: HookConfig::focaslens(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(FocasLensAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/focaslens.rs"]
mod tests;
