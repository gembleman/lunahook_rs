use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::reverse_find_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const FILE_EVIDENCE: &str = "Data/*.sdat";

const SIG_A: &str = "80 ?? 5C 75";
const SIG_B: &str = "80 ?? ?? ?? 5C 75";

const FUNCSTART: &str = "51 53";

const FUNCSTART_RANGE: usize = 0x100;

const SIG_H2: &str = "8B CA C1 E9 02 F3 A5";

impl HookConfig {
    fn utawarerumono_h() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "utawarerumono",
            hook_type: HookType::CODEC_UTF8 | HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    fn utawarerumono_h2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "utawarerumono",
            hook_type: HookType::CODEC_UTF8 | HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Esi),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UtawarerumonoAdapter;

impl UtawarerumonoAdapter {
    pub const fn name(self) -> &'static str {
        "utawarerumono"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse(FILE_EVIDENCE).matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        if let Some(found) = self.h_in_ranges(input) {
            return found;
        }
        self.h2_in_ranges(input)
    }

    fn h_in_ranges(&self, input: &dyn ScanInput) -> Option<DiscoveryResult> {
        let sig_a = BytePattern::must_parse(SIG_A);
        let funcstart = BytePattern::must_parse(FUNCSTART);
        let mut candidates = Vec::new();
        for sig in [&sig_a, &BytePattern::must_parse(SIG_B)] {
            for range in input.ranges().iter().filter(|r| r.executable) {
                let Some(off) = sig.find(&range.bytes) else {
                    continue;
                };
                let Some(addr) = range.base.checked_add(off) else {
                    continue;
                };

                let Some(faddr) = reverse_find_in_range(&funcstart, range, addr, FUNCSTART_RANGE)
                else {
                    return Some(DiscoveryResult::NoMatch);
                };
                candidates.push(HookCandidate {
                    address: faddr,
                    config: HookConfig::utawarerumono_h(),
                });
            }
        }
        if candidates.is_empty() {
            None
        } else {
            Some(DiscoveryResult::Found(candidates))
        }
    }

    fn h2_in_ranges(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let sig = BytePattern::must_parse(SIG_H2);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in sig.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset + 2) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: addr,
                    config: HookConfig::utawarerumono_h2(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(UtawarerumonoAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/utawarerumono.rs"]
mod tests;
