use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const GATE_FILES: &[&str] = &["script.msb", "data*.ym"];

const SIG: &str = "8B 44 24 0C 59 33 F6 8A 08 84 C9 74 16 0F B6 C9 F6 81 ?? ?? ?? ?? 04 74 06 40 80 38 00 74 04 46 40 EB E4";

const MAX_CAGE_FUNCTION_BACK: usize = 0x100;

impl HookConfig {
    pub fn cage() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Cage",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CageAdapter;

impl CageAdapter {
    pub const fn name(self) -> &'static str {
        "Cage"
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
                    find_enclosing_aligned_function(range, addr, MAX_CAGE_FUNCTION_BACK)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: function,
                        config: HookConfig::cage(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(CageAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/cage.rs"]
mod tests;
