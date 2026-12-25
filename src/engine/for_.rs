use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_funcstart;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const FILE_EVIDENCE: [&str; 5] = ["se", "info", "Grphic", "Data0*", "mid/M*.MID"];

const SIG: &str = "8B 55 08 33 C0 66 8B 02 3D 5C 6E 00 00 75 0B 8B 4D 08 83 C1 02 89 4D 08 EB ??";

const FUNC_BACK: usize = 0x200;

impl HookConfig {
    fn for_() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "For",
            hook_type: HookType::FULL_STRING | HookType::USING_STRING,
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
pub struct ForAdapter;

impl ForAdapter {
    pub const fn name(self) -> &'static str {
        "For"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = FILE_EVIDENCE
            .iter()
            .map(|p| FileEvidence::parse(p))
            .collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(func) = find_funcstart(range, addr, FUNC_BACK) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: func,
                config: HookConfig::for_(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ForAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/for_.rs"]
mod tests;
