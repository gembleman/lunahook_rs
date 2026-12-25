use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SET_TEXT_SIG: &str = "48 89 5c 24 10 48 89 74 24 18 48 89 7c 24 20 55 41 54 41 55 41 56 41 57 48 8d 6c 24 ?? 48 81 ec ?? ?? ?? ?? 45 8b f9 49 8b f8 4c 8b ea 48 8b d9 33 f6 40 38 b1 ?? ?? ?? ?? 74 ?? 48 8b 01 33 d2 ff 50 30";

const WRAPPER_SIG: &str = "48 89 5c 24 08 57 48 83 ec 30 4c 8b d1 4c 8b 05 ?? ?? ?? ?? 4d 85 c0 74 ?? 49 8d 88 ?? ?? ?? ?? 48 8b 1d ?? ?? ?? ?? 48 85 db 74 ?? f0 ff 43 08 48 8b 1d ?? ?? ?? ?? 4c 8b 05 ?? ?? ?? ?? 4c 89 44 24 20 48 89 5c 24 28 48 8b 01 45 0f b6 88 ?? ?? ?? ?? 4c 8b c2 49 8b d2 ff 50 20";

const SMASH_EVIDENCE: &[&str] = &["null-ge-*-dynamic.dll", "smashboot.dat"];

impl HookConfig {
    pub const fn smash(register: Register) -> Self {
        Self {
            architecture: Architecture::X64,
            name: "smash",
            hook_type: HookType::CODEC_UTF8
                .union(HookType::USING_STRING)
                .union(HookType::FULL_STRING)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(register),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SmashAdapter;

impl SmashAdapter {
    pub const fn name(self) -> &'static str {
        "smash"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(SMASH_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        match set_text(input).or_else(|| set_text_wrapper(input)) {
            Some(candidate) => DiscoveryResult::Found(vec![candidate]),
            None => DiscoveryResult::NoMatch,
        }
    }
}

fn first_match<'a>(
    input: &'a dyn ScanInput,
    signature: &str,
) -> Option<(&'a super::ScanRange, usize)> {
    let pattern = BytePattern::must_parse(signature);
    input.ranges().iter().find_map(|range| {
        let offset = *pattern.scan(&range.bytes).first()?;
        Some((range, range.base.checked_add(offset)?))
    })
}

fn set_text(input: &dyn ScanInput) -> Option<HookCandidate> {
    let (range, match_address) = first_match(input, SET_TEXT_SIG)?;
    Some(HookCandidate {
        address: find_enclosing_aligned_function(range, match_address, MAX_FUNCTION_SIZE)?,
        config: HookConfig::smash(Register::R8),
    })
}

fn set_text_wrapper(input: &dyn ScanInput) -> Option<HookCandidate> {
    let (_, address) = first_match(input, WRAPPER_SIG)?;
    Some(HookCandidate {
        address,
        config: HookConfig::smash(Register::Rdx),
    })
}

super::impl_engine_adapter!(SmashAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/smash.rs"]
mod tests;
