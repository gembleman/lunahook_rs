use super::check::{FileEvidence, resource_contains};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};

const ADV_PLAYER_HD_FILES: &[&str] = &["AdvHD.exe", "AdvHD.dll"];

const ESCUDE_IGNORE_FILES: &[&str] = &["gfx.bin", "snd.bin", "voc.bin"];

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdvPlayerHDAdapter;

impl AdvPlayerHDAdapter {
    pub const fn name(self) -> &'static str {
        "AdvPlayerHD"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if ADV_PLAYER_HD_FILES
            .iter()
            .any(|pattern| FileEvidence::parse(pattern).matches_any(input))
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(AdvPlayerHDAdapter);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DpmAdapter;

impl DpmAdapter {
    pub const fn name(self) -> &'static str {
        "DPM"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("data_cg.dpm").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(DpmAdapter);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EscudeIgnoreAdapter;

impl EscudeIgnoreAdapter {
    pub const fn name(self) -> &'static str {
        "Escude_ignore"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if ESCUDE_IGNORE_FILES
            .iter()
            .any(|pattern| FileEvidence::parse(pattern).matches_any(input))
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(EscudeIgnoreAdapter);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChartreuxAdapter;

impl ChartreuxAdapter {
    pub const fn name(self) -> &'static str {
        "Chartreux"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if resource_contains(input, "Chartreux") {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ChartreuxAdapter);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PatisserieAdapter;

impl PatisserieAdapter {
    pub const fn name(self) -> &'static str {
        "Patisserie"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files = ["dingir/data/bg.bin", "dingir/data/abb/*.abb"]
            .iter()
            .all(|pattern| FileEvidence::parse(pattern).matches_any(input));
        if files {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(PatisserieAdapter);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OldSystem40IniAdapter;

impl OldSystem40IniAdapter {
    pub const fn name(self) -> &'static str {
        "oldSystem40ini"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("System40.ini").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(OldSystem40IniAdapter);

#[cfg(test)]
#[path = "../../tests/unit/engine/noengine.rs"]
mod tests;
