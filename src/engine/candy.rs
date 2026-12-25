use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_between_bytes, string_filter_bytes};
use crate::params::{HookParam, HookType};

pub const CANDY_SYSTEMC_SIG: &str = "8a 0a 33 c0";

pub const CANDY_HOOK1_STAGE1_SIG: &str = "80 f9 24 ??";

pub const CANDY2_SIG: &str = "3c 5b";

pub const CANDY_HH_SIG: &str = "3c 24 75 ?? 80 7e 01 00 74 ?? 83 ?? 02 83 ?? 02";

pub const CANDY3_PROBE: &str = "24 75";

pub const CANDY3_SEH_SIG: &str =
    "CC 55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 74 53 56 57";

pub const CANDY_WILLOWSOFT_SIG: &str =
    "A1 ?? ?? ?? ?? 89 45 F8 83 7D F8 10 74 ?? 83 7D F8 18 74 ?? 83 7D F8 20 74 ??";

pub fn candy_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"$L");
    string_filter_bytes(buffer, b"$M");
    string_filter_bytes(buffer, b"$S");
    string_filter_between_bytes(buffer, b"[", b"]");
    string_filter_between_bytes(buffer, b"&", b";");
}

impl HookConfig {
    pub fn system_c() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SystemC",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn candy_entry() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Candy",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(candy_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn candy_hh() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Candy",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(candy_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn candy3_stack() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "candy3",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn candy3_eax() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "candy3",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn system_c3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SystemC#3",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn candy_willowsoft() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "WillowSoft",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

fn candy_hook1_anchor(range: &ScanRange) -> Option<usize> {
    let marker = BytePattern::must_parse(CANDY_HOOK1_STAGE1_SIG);
    let anchor = BytePattern::must_parse(CANDY_SYSTEMC_SIG);
    for offset in marker.scan(&range.bytes) {
        let floor = offset.saturating_sub(0xff);
        let mut j = offset;
        loop {
            if j + anchor.len() <= range.bytes.len()
                && anchor.matches(&range.bytes[j..j + anchor.len()])
            {
                return range.base.checked_add(j);
            }
            if j == floor {
                break;
            }
            j -= 1;
        }
    }
    None
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CandyAdapter;

impl CandyAdapter {
    pub const fn name(self) -> &'static str {
        "Candy"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("*.fpk").matches_any(input)
                || FileEvidence::parse("data/*.fpk").matches_any(input)
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let match_fpk = FileEvidence::parse("*.fpk").matches_any(input)
            || FileEvidence::parse("data/*.fpk").matches_any(input);

        if match_fpk {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn discover_insert_candy_hook(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat_candy2 = BytePattern::must_parse(CANDY2_SIG);
        let pat_hh = BytePattern::must_parse(CANDY_HH_SIG);
        let pat_seh = BytePattern::must_parse(CANDY3_SEH_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(anchor_addr) = candy_hook1_anchor(range) {
                candidates.push(HookCandidate {
                    address: anchor_addr,
                    config: HookConfig::system_c(),
                });
                break;
            }
        }

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_candy2.scan(&range.bytes) {
                if let Some(fn_addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|addr| find_enclosing_aligned_function(range, addr, 0x100))
                {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::candy_entry(),
                    });
                }
            }

            for offset in pat_hh.scan(&range.bytes) {
                if let Some(fn_addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|addr| find_enclosing_aligned_function(range, addr, 0x400))
                {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::candy_hh(),
                    });
                }
            }

            for offset in BytePattern::must_parse(CANDY3_PROBE).scan(&range.bytes) {
                let hit = range.base.checked_add(offset);
                let Some(addr) = hit else { continue };

                let prefix_ok = match addr - range.base {
                    0 | 1 => false,
                    i => {
                        range.bytes[i - 1] == 0x3c
                            || (range.bytes[i - 2] == 0x83 && range.bytes[i - 1] == 0xf9)
                    }
                };
                if !prefix_ok {
                    continue;
                }

                let Some(fn_addr) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                let head = fn_addr - range.base;
                let config = match range.bytes.get(head) {
                    Some(0x55) => HookConfig::candy3_stack(),
                    Some(0x56) => HookConfig::candy3_eax(),
                    _ => continue,
                };
                candidates.push(HookCandidate {
                    address: fn_addr,
                    config,
                });
                break;
            }

            for offset in pat_seh.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + 1) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::system_c3(),
                    });
                }
            }
        }

        candidates
    }

    fn discover_willowsoft(input: &dyn ScanInput) -> Vec<HookCandidate> {
        const MAX_FUNCTION_DISTANCE: usize = 0x20;

        let pat = BytePattern::must_parse(CANDY_WILLOWSOFT_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(&offset) = pat.scan(&range.bytes).first() else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(func_addr) =
                find_enclosing_aligned_function(range, addr, MAX_FUNCTION_DISTANCE)
            else {
                return Vec::new();
            };
            return vec![HookCandidate {
                address: func_addr,
                config: HookConfig::candy_willowsoft(),
            }];
        }
        Vec::new()
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let candy = Self::discover_insert_candy_hook(input);
        if !candy.is_empty() {
            return DiscoveryResult::Found(candy);
        }
        DiscoveryResult::from_candidates(Self::discover_willowsoft(input))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/candy.rs"]
mod tests;
