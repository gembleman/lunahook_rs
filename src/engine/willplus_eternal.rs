use super::check::{CheckBy, check};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};

pub const GLYPH_W_MODULE: &str = "gdi32.dll";
pub const GLYPH_W_SYMBOL: &str = "GetGlyphOutlineW";

const STRING_FILE_INFO: &str = "Will Plus/ETERNAL";
const REQUIRED_FILE: &str = "Data/Rio.arc";

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WillPlusEternalAdapter;

impl WillPlusEternalAdapter {
    pub const fn name(self) -> &'static str {
        "WillPlusETERNAL"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            check(&CheckBy::StringFileInfo(STRING_FILE_INFO), input)
                && check(&CheckBy::File(REQUIRED_FILE), input)
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/willplus_eternal.rs"]
mod tests;
