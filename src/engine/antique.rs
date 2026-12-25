use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::MAX_FUNCTION_SIZE;
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const GATE_FILES: &[&str] = &["*.VMC", "vorbis.acm", "SE.DAT", "PACK.DAT"];

const SIG: &str = "80 38 81 75 ?? 8A 40 01 3C 41 7C ?? 3C 44 7F ??";

pub fn antique_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static I: AtomicUsize = AtomicUsize::new(0);

    let i = I.fetch_add(1, Ordering::Relaxed);
    if i % 2 == 1 {
        buffer.clear();
        return;
    }

    string_filter_bytes(buffer, &[0x5c, 0x6e]);
}

impl HookConfig {
    pub fn antique() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "antique",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                indirect: Some(0),
            }),
            filter: Some(antique_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AntiqueAdapter;

impl AntiqueAdapter {
    pub const fn name(self) -> &'static str {
        "antique"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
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
                if let Some(function) =
                    find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: function,
                        config: HookConfig::antique(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(AntiqueAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/antique.rs"]
mod tests;
