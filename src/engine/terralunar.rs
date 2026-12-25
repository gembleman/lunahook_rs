use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const H2_SIG: &str = "8B 4D 0C 0F BE 51 01 B8 00 01 00 00";

const H1_SIG: &str = "8A 08 81 F9 9F 00 00 00 7E";

pub fn terralunar_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"[w]");
}

impl HookConfig {
    pub fn atelierd() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AtelierD",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn terralunar() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TerraLunar",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(terralunar_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TerraLunarAdapter;

impl TerraLunarAdapter {
    pub const fn name(self) -> &'static str {
        "TerraLunar"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("data_script.pac").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn h2(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let pat = BytePattern::must_parse(H2_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) =
                    find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                out.push(HookCandidate {
                    address: function,
                    config: HookConfig::atelierd(),
                });
            }
        }
        out
    }

    fn h1(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let pat = BytePattern::must_parse(H1_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                out.push(HookCandidate {
                    address: addr,
                    config: HookConfig::terralunar(),
                });
            }
        }
        out
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Self::h2(input);
        candidates.extend(Self::h1(input));
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(TerraLunarAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/terralunar.rs"]
mod tests;
