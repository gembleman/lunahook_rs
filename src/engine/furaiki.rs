use super::check::{FileEvidence, check_file_all};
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

const GATE_FILES: &[&str] = &["bin/Grp_*.dat", "bin/Snd_*.dat", "ap/*.dat"];

const SIG: &str = "55 56 8B F0 33 ED 39 AE CC 08 00 00 C6 86 C9 00 00 00 01 89 AE D0 08 00 00 7E 68 57 8D BE CB 00 00 00";

const TEXT_OFFSET: usize = 203;

const STRIDE: usize = 256;

const COUNT_OFFSET: usize = 2252;

pub fn furaiki_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let a1 = context.eax;
    #[cfg(target_arch = "x86_64")]
    let a1 = context.rax;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let a1 = 0usize;
    if a1 == 0 {
        return;
    }

    let Some(count) =
        crate::engine::safe_read::u32(a1.wrapping_add(COUNT_OFFSET)).map(|value| value as usize)
    else {
        return;
    };
    let mut out: Vec<u8> = Vec::with_capacity(crate::protocol::TEXT_BUFFER_SIZE);
    let mut v4 = a1.wrapping_add(TEXT_OFFSET);
    let mut v2 = 0usize;

    loop {
        let remaining = crate::protocol::TEXT_BUFFER_SIZE - out.len();
        out.extend(crate::engine::safe_read::c_string(v4, remaining));
        v2 += 1;
        if out.len() >= crate::protocol::TEXT_BUFFER_SIZE || v2 >= count {
            break;
        }
        v4 = v4.wrapping_add(STRIDE);
    }
    buffer.assign_bytes(&out);
}

impl HookConfig {
    pub fn furaiki() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Furaiki",
            hook_type: HookType::FULL_STRING | HookType::USING_STRING | HookType::NO_CONTEXT,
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
            text_fun: Some(furaiki_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FuraikiAdapter;

impl FuraikiAdapter {
    pub const fn name(self) -> &'static str {
        "Furaiki"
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

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::furaiki(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(FuraikiAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/furaiki.rs"]
mod tests;
