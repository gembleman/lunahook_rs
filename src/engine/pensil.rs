use super::check::{CheckBy, FileEvidence, check, resource_contains};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_ansi;
use crate::text::TextReadOptions;

pub const FILE_ANY_EVIDENCE: &[&str] = &["PSetup.exe", "PENCIL.*"];
pub const FILE_MOVIE_TEXTURE: &str = "MovieTexture.dll";
pub const FILE_ALL_EVIDENCE: &[&str] = &[
    "archive.dat",
    "bgm.dat",
    "se.dat",
    "voice.dat",
    "save/syssave.dat",
];

const SIG_SCENARIO: &str = "75 09 5d 5f 33 c0 5e 83 c4 10 c3";

const SIG_SCENARIO_FALLBACK: &str = "0f ?? ?? 3d 5c 63 00 00";

const SIG_OTHER: &str = "83 7e 14 00 75 09 33 c0 5e 83 c4 28 c2 08 00";

const SIG_2RM: &str = "80 3f 00 0f 84 db 00 00 00 0f b7 17 8b 4c 24 10 52 89 4c 24 2c e8";

const ADDR_OFFSET_2RM: usize = 9;

const SIG_ABALONE: &str = "d8 0d ?? ?? ?? ?? d9 50 ?? d9 58 ?? db 44 24 ?? d8 0d ?? ?? ?? ?? d9 50 ?? d9 58 ?? db 44 24 ?? d8 0d ?? ?? ?? ?? d9 50 ?? d9 58 ??";

const ENCLOSING_RANGE: usize = 0x100;

pub fn pensil_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let s = buffer.as_bytes().to_vec();
    let s = re_sub_ansi(&s, hp, r"\\\{(.*?)\|(.*?)\}", Some(1));
    buffer.assign_bytes(&s);
}

impl HookConfig {
    fn pensil() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Pensil",
            hook_type: HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    fn embed(name: &'static str, slot: usize) -> Self {
        Self {
            architecture: Architecture::X86,
            name,
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(pensil_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn two_rm() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "2RM",
            hook_type: HookType::NO_CONTEXT | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edi),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),

                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    fn pensil_abalone() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "abalone",
            hook_type: HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PensilAdapter;

impl PensilAdapter {
    pub const fn name(self) -> &'static str {
        "Pensil"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let any: Vec<FileEvidence> = FILE_ANY_EVIDENCE
            .iter()
            .map(|p| FileEvidence::parse(p))
            .collect();
        let any_hit = any.iter().any(|e| e.matches_any(input));
        let movie = FileEvidence::parse(FILE_MOVIE_TEXTURE).matches_any(input);
        let all = check(&CheckBy::FileAll(FILE_ALL_EVIDENCE), input);
        let resource = resource_contains(input, "2XT -")
            || (resource_contains(input, "2RM") && resource_contains(input, "Adventure Engine"));
        if any_hit || movie || all || resource {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        let scenario_resolved = self.scenario_hook(input, &mut candidates);
        if scenario_resolved {
            self.other_hook(input, &mut candidates);
        }
        self.insert_pensil(input, &mut candidates);
        self.two_rm(input, &mut candidates);
        self.abalone(input, &mut candidates);
        DiscoveryResult::from_candidates(candidates)
    }

    fn scenario_hook(self, input: &dyn ScanInput, out: &mut Vec<HookCandidate>) -> bool {
        let primary = BytePattern::must_parse(SIG_SCENARIO);
        let fallback = BytePattern::must_parse(SIG_SCENARIO_FALLBACK);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = primary.find(&range.bytes) else {
                continue;
            };
            let Some(match_addr) = range.base.checked_add(offset) else {
                continue;
            };
            if let Some(address) =
                find_enclosing_aligned_function(range, match_addr, ENCLOSING_RANGE)
            {
                out.push(HookCandidate {
                    address,
                    config: HookConfig::embed("EmbedPensil", 2),
                });
                return true;
            }
        }

        for range in input.ranges().iter().filter(|r| r.executable) {
            let mut offset = 0usize;
            while let Some(found) = fallback.find(&range.bytes[offset..]) {
                let abs = offset + found;
                offset = abs + 1;
                let Some(match_addr) = range.base.checked_add(abs) else {
                    continue;
                };
                if let Some(address) =
                    find_enclosing_aligned_function(range, match_addr, ENCLOSING_RANGE)
                {
                    out.push(HookCandidate {
                        address,
                        config: HookConfig::embed("EmbedPensil", 2),
                    });
                    return true;
                }
            }
        }
        false
    }

    fn other_hook(self, input: &dyn ScanInput, out: &mut Vec<HookCandidate>) {
        let sig = BytePattern::must_parse(SIG_OTHER);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(match_addr) = range.base.checked_add(offset) else {
                continue;
            };
            if let Some(address) =
                find_enclosing_aligned_function(range, match_addr, super::scan::MAX_FUNCTION_SIZE)
            {
                out.push(HookCandidate {
                    address,
                    config: HookConfig::embed("EmbedPensilChoice", 1),
                });
                return;
            }
        }
    }

    fn insert_pensil(self, input: &dyn ScanInput, out: &mut Vec<HookCandidate>) {
        for range in input.ranges().iter().filter(|r| r.executable) {
            let mut offset = 0usize;
            while offset + 4 <= range.bytes.len() {
                let value = u32::from_le_bytes(
                    range.bytes[offset..offset + 4].try_into().expect("4 bytes"),
                );
                if value == 0x6381 {
                    let Some(match_addr) = range.base.checked_add(offset) else {
                        break;
                    };
                    if let Some(address) =
                        find_enclosing_aligned_function(range, match_addr, ENCLOSING_RANGE)
                    {
                        out.push(HookCandidate {
                            address,
                            config: HookConfig::pensil(),
                        });
                        return;
                    }
                }
                offset += 1;
            }
        }
    }

    fn two_rm(self, input: &dyn ScanInput, out: &mut Vec<HookCandidate>) {
        let sig = BytePattern::must_parse(SIG_2RM);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let window = range.bytes.len().min(X64_MAX_REL_ADDR);
            let Some(offset) = sig.find(&range.bytes[..window]) else {
                continue;
            };
            let Some(address) = range.base.checked_add(offset + ADDR_OFFSET_2RM) else {
                continue;
            };
            out.push(HookCandidate {
                address,
                config: HookConfig::two_rm(),
            });
            return;
        }
    }

    fn abalone(self, input: &dyn ScanInput, out: &mut Vec<HookCandidate>) {
        let sig = BytePattern::must_parse(SIG_ABALONE);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(match_addr) = range.base.checked_add(offset) else {
                continue;
            };
            if let Some(address) =
                find_enclosing_aligned_function(range, match_addr, super::scan::MAX_FUNCTION_SIZE)
            {
                out.push(HookCandidate {
                    address,
                    config: HookConfig::pensil_abalone(),
                });
                return;
            }
        }
    }
}

super::impl_engine_adapter!(PensilAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/pensil.rs"]
mod tests;
