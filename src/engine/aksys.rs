use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec,
};
use super::scan::find_funcstart;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};

const SIG: &str = "68 e9 fd 00 00 56 68 a4 03 00 00 33 ?? 33 ?? e8";

pub fn aksys_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"@1r");
    string_filter_bytes(buffer, b"@-1r");
}

impl HookConfig {
    pub fn aksys() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Aksys",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Edx),
                indirect: None,
            }),
            filter: Some(aksys_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AksysAdapter;

impl AksysAdapter {
    pub const fn name(self) -> &'static str {
        "Aksys"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if super::check::check_file_any(input, &[super::check::FileEvidence::parse("System.bra")]) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = pat.find(&range.bytes) else {
                continue;
            };
            let match_addr = range.base + offset;
            let Some(func) = find_funcstart(range, match_addr, 0x100) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: func,
                config: HookConfig::aksys(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(AksysAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/aksys.rs"]
mod tests;
