use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::{FilterBuffer, char_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG: &str = "C1 E9 02 F3 A5 8B CA 83 E1 03 F3 A4 5F B8 01 00 00 00";

pub fn sysd_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_filter_bytes(buffer, b'\n');
}

impl HookConfig {
    pub fn sysd() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Sysd",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Esi),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0x12,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                indirect: None,
            }),
            filter: Some(sysd_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SysdAdapter;

impl SysdAdapter {
    pub const fn name(self) -> &'static str {
        "Sysd"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("*.dpk"),
                FileEvidence::parse("SYSD.INI"),
            ],
        ) {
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
                    config: HookConfig::sysd(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(SysdAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/sysd.rs"]
mod tests;
