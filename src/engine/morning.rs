use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const GATE_FILE: &str = "*.ttd";

const SIG_A: &str = "8A ?? 81 ?? 81 00 00 00";

const SIG_B: &str = "8A ?? ?? 81 00 00 00";

fn mov_xl_exx(modrm: u8) -> Option<Register> {
    match modrm & 7 {
        3 => Some(Register::Ebx),
        0 => Some(Register::Eax),
        1 => Some(Register::Ecx),
        2 => Some(Register::Edx),
        6 => Some(Register::Esi),
        7 => Some(Register::Edi),
        _ => None,
    }
}

impl HookConfig {
    fn morning(register: Register) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "morning",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(register),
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
pub struct MorningAdapter;

impl MorningAdapter {
    pub const fn name(self) -> &'static str {
        "morning"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(input, &[FileEvidence::parse(GATE_FILE)]) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();

        for (sig, jump_off) in [
            (BytePattern::must_parse(SIG_A), 8usize),
            (BytePattern::must_parse(SIG_B), 7usize),
        ] {
            for range in input.ranges().iter().filter(|r| r.executable) {
                for offset in sig.scan(&range.bytes) {
                    let Some(follow) = range.bytes.get(offset + jump_off) else {
                        continue;
                    };

                    if !(0x7c..=0x7f).contains(follow) {
                        continue;
                    }

                    let Some(register) = mov_xl_exx(range.bytes[offset + 1]) else {
                        continue;
                    };
                    let Some(address) = range.base.checked_add(offset) else {
                        continue;
                    };
                    candidates.push(HookCandidate {
                        address,
                        config: HookConfig::morning(register),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(MorningAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/morning.rs"]
mod tests;
