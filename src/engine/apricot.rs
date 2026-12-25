use super::check::{FileEvidence, check_file_all};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

const OLD_GATES: &[&[&str]] = &[
    &[
        "adv.dat",
        "bgm.dat",
        "map.dat",
        "minichara.dat",
        "minigame.dat",
        "SCENARIO.dat",
        "SE.dat",
        "std.dat",
        "system.dat",
        "voice.dat",
    ],
    &[
        "adv.dat",
        "bgm.dat",
        "field.dat",
        "mini.dat",
        "script.dat",
        "SE.dat",
        "std.dat",
        "system.dat",
        "voice.dat",
    ],
    &[
        "adv.dat",
        "bgm.dat",
        "script.dat",
        "SE.dat",
        "sec.dat",
        "std.dat",
        "system.dat",
        "voice.dat",
    ],
    &[
        "sec.dat",
        "bgm.dat",
        "script.dat",
        "SE.dat",
        "std.dat",
        "system.dat",
        "voice.dat",
        "adv/event.dat",
        "adv/sprite.dat",
        "adv/mask.dat",
        "adv/effect.dat",
        "adv/bg.dat",
    ],
];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApricotAdapter;

impl ApricotAdapter {
    pub const fn name(self) -> &'static str {
        "ApRicoT"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("arc.a*").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ApricotAdapter);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApricotLastAdapter;

impl ApricotLastAdapter {
    pub const fn name(self) -> &'static str {
        "ApRicoTlast"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("arc.dat").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ApricotLastAdapter, certain = false);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApricotOldAdapter;

impl ApricotOldAdapter {
    pub const fn name(self) -> &'static str {
        "ApRicoTOld"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let matched = OLD_GATES.iter().any(|trio| {
            let patterns: Vec<FileEvidence> = trio.iter().map(|p| FileEvidence::parse(p)).collect();
            check_file_all(input, &patterns)
        });
        if matched {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ApricotOldAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/apricot.rs"]
mod tests;
