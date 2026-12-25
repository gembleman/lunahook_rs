use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::find_funcstart;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::params::{HookParam, HookType};

const SIG: &str = "8B D8 80 FB 20 77 ?? 8B C3 2C 01 0F ?? ?? ?? ?? ?? 2C 09 0F ?? ?? ?? ?? ?? E9";

const FUNCSTART_RANGE: usize = 0x100;

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

pub fn terios_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    const LEADING_BYTES_CHECKED: usize = 2;
    let bytes = buffer.as_bytes();
    if all_ascii_bytes(&bytes[..bytes.len().min(LEADING_BYTES_CHECKED)]) {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn terios() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TERIOS",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(terios_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TeriosAdapter;

impl TeriosAdapter {
    pub const fn name(self) -> &'static str {
        "TERIOS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::StringFileInfo("TERIOS")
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
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(addr) = pat
                .find(&range.bytes)
                .and_then(|offset| range.base.checked_add(offset))
            else {
                continue;
            };
            return match find_funcstart(range, addr, FUNCSTART_RANGE) {
                Some(func) => DiscoveryResult::Found(vec![HookCandidate {
                    address: func,
                    config: HookConfig::terios(),
                }]),
                None => DiscoveryResult::NoMatch,
            };
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(TeriosAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/terios.rs"]
mod tests;
