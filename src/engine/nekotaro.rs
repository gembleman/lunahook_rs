use super::check::{CheckBy, check};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::filters::{FilterBuffer, string_replacer_bytes};
use crate::params::HookParam;
use crate::stringutils::re_sub_ansi;

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NekotaroAdapter;

pub fn nekotaro_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    string_replacer_bytes(buffer, b"@n", b"\n");
    string_replacer_bytes(buffer, b"\x87\x52", b"!?");
    let s = re_sub_ansi(buffer.as_bytes(), hp, r"@[xCP]\d", None);
    let s = re_sub_ansi(&s, hp, r"@c\d+", None);
    buffer.assign_bytes(&s);
}

impl NekotaroAdapter {
    pub const fn name(self) -> &'static str {
        "Nekotaro"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(
            &CheckBy::ResourceStr("Nekotaro Game System for Win95/98"),
            input,
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(NekotaroAdapter, certain = false);

#[cfg(test)]
#[path = "../../tests/unit/engine/nekotaro.rs"]
mod tests;
