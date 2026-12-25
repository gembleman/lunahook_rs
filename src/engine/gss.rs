use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::str_replace_bytes;

const SIG: &str = "8B 54 24 0C 53 55 56 8B 74 24 1C 57 66 8B 3D ?? ?? ?? ?? 0F B7 C7 8D 0C";

const FILES: &[&str] = &[
    "Gss.exe",
    "scrdata.arc",
    "scrdata.bin",
    "OMDATA.arc",
    "OMBGM.arc",
];

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

pub fn gss_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let replaced = str_replace_bytes(buffer.as_bytes(), b"\n", b"\n");
    buffer.assign_vec(replaced);
}

impl HookConfig {
    pub fn gss() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GSS_Layout",
            hook_type: HookType::USING_STRING.union(HookType::FULL_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(gss_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GssAdapter;

impl GssAdapter {
    pub const fn name(self) -> &'static str {
        "GSS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(FILES)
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
            if let Some(addr) = pat
                .find(&range.bytes)
                .and_then(|offset| range.base.checked_add(offset))
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::gss(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(GssAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/gss.rs"]
mod tests;
