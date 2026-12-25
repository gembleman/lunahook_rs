use super::check::FileEvidence;
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const HOOK1_SIG: &str = "4A 23 D1 69 D2 00 0F 00 00 8B CA 89 4C 24 24 85 FF 74 3A";

const HOOK1_OFFSET: i64 = 0xf;

const HOOK2_SIG: &str = "81 FD 41 81 00 00 7C ?? 81 FD 9A 82 00 00 7E";

const HOOK2_BACK_RANGE: usize = 0x1000;

impl HookConfig {
    pub fn syuntada1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Syuntada",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ebp),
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

    pub fn syuntada2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Syuntada",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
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
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyuntadaAdapter;

impl SyuntadaAdapter {
    pub const fn name(self) -> &'static str {
        "Syuntada"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("dSch.dat").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let hook1 = self.discover_1(input);
        match hook1 {
            DiscoveryResult::Found(_) => hook1,
            _ => self.discover_2(input),
        }
    }

    pub fn discover_1(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(HOOK1_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = super::config::resolve_scan_match(
                    AddressResolution::MatchPlusConstant {
                        constant: HOOK1_OFFSET,
                    },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::syuntada1(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover_2(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(HOOK2_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = super::config::resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: HOOK2_BACK_RANGE,
                    },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::syuntada2(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(SyuntadaAdapter, certain = true);

#[cfg(test)]
#[path = "../../tests/unit/engine/syuntada.rs"]
mod tests;
