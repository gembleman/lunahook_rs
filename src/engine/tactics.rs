use super::check::resource_contains;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::filters::FilterBuffer;
use crate::params::HookParam;

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TacticsAdapter;

pub fn tactics_r_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let bytes: Vec<u8> = buffer
        .as_bytes()
        .iter()
        .copied()
        .filter(|b| !matches!(b, 0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x11))
        .collect();
    buffer.assign_bytes(&bytes);
}

pub fn tactics_char_filter_every_other(buffer: &mut FilterBuffer, idx: &mut usize) {
    *idx = idx.wrapping_add(1);
    if !idx.is_multiple_of(2) {
        buffer.clear();
    }
}

impl TacticsAdapter {
    pub const fn name(self) -> &'static str {
        "TACTICS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if resource_contains(input, "ﾀｸﾃｨｸｽ") || resource_contains(input, "Tactics") {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(TacticsAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/tactics.rs"]
mod tests;
