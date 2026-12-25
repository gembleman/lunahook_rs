use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_call_address, find_enclosing_aligned_function,
    find_xref_reverse_checkcallop,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const XUSE1_SIG: &str = "6A 00 ?? 6A 05 ?? ?? FF 15 ?? ?? ?? ?? 8B F0 83 FE FF";

const XUSE2_SIG: &str = "68 34 01 00 00";

const XUSEX_SIG: &str =
    "55 8B EC 83 7D 1C 07 72 07 C7 45 1C 06 00 00 00 83 7D 1C 04 73 2C 8B 45 24";

pub const IS_DBCS_LEAD_BYTE_EX_MODULE: &str = "kernel32.dll";

pub const IS_DBCS_LEAD_BYTE_EX_SYMBOL: &str = "IsDBCSLeadByteEx";

const XUSE1_EMBED_PREFIX: [u8; 6] = [0x51, 0x68, 0xA4, 0x03, 0x00, 0x00];

const XUSE1_EMBED_SUFFIX: [u8; 2] = [0x85, 0xC0];

const CALL_INDIRECT_SIZE: usize = 6;

const XUSE2_XADDR_CALLS: usize = 2;

const XUSE2_OUTER_CALLS: usize = 3;

impl HookConfig {
    pub fn xuse1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "XUSE",
            hook_type: HookType::CODEC_ANSI_BE | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edi),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn xuse2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "XUSE2",
            hook_type: HookType::CODEC_ANSI_BE | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                indirect: None,
            }),
            filter: Some(xuse2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn xuse_embed() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "XUSE",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(8))),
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

    pub fn xusex_fallback() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "XUSE",
            hook_type: HookType::USING_CHAR | HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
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

pub fn xuse2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let bytes = buffer.as_bytes();
    if bytes.iter().all(|&b| b == 0 || b == b' ') {
        buffer.clear();
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XuseAdapter;

impl XuseAdapter {
    pub const fn name(self) -> &'static str {
        "XUSE"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("CD\\BV*").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn discover_xuse1(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let pat = BytePattern::must_parse(XUSE1_SIG);
        let mut out = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(address) = range.base.checked_add(offset + 7) else {
                    continue;
                };
                out.push(HookCandidate {
                    address,
                    config: HookConfig::xuse1(),
                });
            }
        }
        out
    }

    fn discover_xuse2(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let pat = BytePattern::must_parse(XUSE2_SIG);
        let mut out = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(address) = range.base.checked_add(offset) else {
                    continue;
                };
                out.push(HookCandidate {
                    address,
                    config: HookConfig::xuse2(),
                });
            }
        }
        out
    }

    fn discover_xusex(
        input: &dyn ScanInput,
        is_dbcs_lead_ex: Option<usize>,
    ) -> Option<HookCandidate> {
        let pat = BytePattern::must_parse(XUSEX_SIG);
        let xaddr = input
            .ranges()
            .iter()
            .filter(|r| r.executable)
            .find_map(|range| {
                pat.scan(&range.bytes)
                    .first()
                    .and_then(|&offset| range.base.checked_add(offset))
            })?;

        if let Some(candidate) = Self::xuse_embed_candidate(input, xaddr, is_dbcs_lead_ex) {
            return Some(candidate);
        }
        Some(HookCandidate {
            address: xaddr,
            config: HookConfig::xusex_fallback(),
        })
    }

    fn xuse_embed_candidate(
        input: &dyn ScanInput,
        xaddr: usize,
        is_dbcs_lead_ex: Option<usize>,
    ) -> Option<HookCandidate> {
        match is_dbcs_lead_ex {
            Some(target) => Self::xuse1_pattern(input, target),
            None => Self::xuse2_chain(input, xaddr),
        }
    }

    fn xuse1_pattern(input: &dyn ScanInput, target: usize) -> Option<HookCandidate> {
        for range in input.ranges().iter().filter(|r| r.executable) {
            let mut offset = 0usize;
            while let Some(call_addr) = find_call_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                target,
                offset,
                0,
            ) {
                let idx = call_addr.wrapping_sub(range.base);
                if let Some(prefix_start) = idx.checked_sub(XUSE1_EMBED_PREFIX.len()) {
                    let suffix_start = idx + CALL_INDIRECT_SIZE;
                    let suffix_end = suffix_start + XUSE1_EMBED_SUFFIX.len();
                    if suffix_end <= range.bytes.len()
                        && range.bytes[prefix_start..idx] == XUSE1_EMBED_PREFIX
                        && range.bytes[suffix_start..suffix_end] == XUSE1_EMBED_SUFFIX
                    {
                        let pattern_start = range.base + prefix_start;
                        return find_enclosing_aligned_function(
                            range,
                            pattern_start,
                            MAX_FUNCTION_SIZE,
                        )
                        .map(|addr| HookCandidate {
                            address: addr,
                            config: HookConfig::xuse_embed(),
                        });
                    }
                }
                offset = idx + 1;
            }
        }
        None
    }

    fn xuse2_chain(input: &dyn ScanInput, xaddr: usize) -> Option<HookCandidate> {
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(range_end) = range.base.checked_add(range.bytes.len()) else {
                continue;
            };
            let refs = find_xref_reverse_checkcallop(range, xaddr, range.base, range_end, 0xe8);
            if refs.len() != XUSE2_XADDR_CALLS {
                continue;
            }
            let first_caller = find_enclosing_aligned_function(range, refs[0], MAX_FUNCTION_SIZE);
            let second_caller = find_enclosing_aligned_function(range, refs[1], MAX_FUNCTION_SIZE);
            let (Some(first_caller), Some(second_caller)) = (first_caller, second_caller) else {
                continue;
            };
            if first_caller != second_caller {
                continue;
            }
            let outer_refs =
                find_xref_reverse_checkcallop(range, first_caller, range.base, range_end, 0xe8);
            if outer_refs.len() != XUSE2_OUTER_CALLS {
                continue;
            }
            let last = *outer_refs.last().expect("checked len == 3");
            if let Some(addr) = find_enclosing_aligned_function(range, last, MAX_FUNCTION_SIZE) {
                return Some(HookCandidate {
                    address: addr,
                    config: HookConfig::xuse_embed(),
                });
            }
        }
        None
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_export(input, None)
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        is_dbcs_lead_ex: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        if let Some(candidate) = Self::discover_xusex(input, is_dbcs_lead_ex) {
            return DiscoveryResult::Found(vec![candidate]);
        }
        super::config::first_success(vec![
            Box::new(|| {
                let c = Self::discover_xuse1(input);
                DiscoveryResult::from_candidates(c)
            }) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| {
                let c = Self::discover_xuse2(input);
                DiscoveryResult::from_candidates(c)
            }) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/xuse.rs"]
mod tests;
