use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::{
    CALLER_SEARCH_SIZE, MAX_FUNCTION_SIZE, MEMORY_PADDING_OFFSET, find_caller_address,
    find_enclosing_aligned_function,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};
use std::collections::BTreeMap;

const XX: u8 = 0x11;

const GETPTR_SIGNATURE: &[u8] = &[
    0xB8, 0x42, 0x81, 0x00, 0x00, 0x66, XX, XX, 0x74, XX, 0xB8, 0x76, 0x81, 0x00, 0x00, 0x66, XX,
    XX, 0x74, XX, 0xB8, 0x78, 0x81, 0x00, 0x00, 0x66, XX, XX, 0x74, XX,
];

const GETPTR2_SIGNATURE: &[u8] = &[0xB8, XX, 0x81, 0x00, 0x00];

pub const EVIDENCE: &str = "data\\pack\\*.cpz";

pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";
pub const GLYPH_MODULE: &str = "gdi32.dll";

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("CMVS signature is a non-empty pattern")
}

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}

impl HookConfig {
    pub fn cmvs_char() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "CMVS",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::R8),
                encoding: SourceEncoding::Ansi { codepage: 0 },

                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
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

    pub fn cmvs_embed() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "EmbedCMVS",
            hook_type: HookType::USING_STRING
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW)
                .union(HookType::EMBED_DYNA_SJIS),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CmvsAdapter;

impl CmvsAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "CMVS"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file(EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn detected(self, input: &dyn DetectionInput) -> bool {
        self.detect(input) == DetectionResult::Match
    }

    pub fn discover_char(self, input: &dyn ScanInput, glyph: usize) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        for range in executable_ranges(input) {
            if let Some(found) = find_caller_address(
                (range, input.readable_main_ranges()),
                Architecture::X64,
                glyph,
                0xCCCCCCCC,
                CALLER_SEARCH_SIZE,
                MEMORY_PADDING_OFFSET,
            ) && let Some(address) = found.checked_add(4)
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::cmvs_char(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover_embed(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let address = match self.getptr(input) {
            Some(found) => found,
            None => {
                let Some(found) = self.getptr2(input) else {
                    return DiscoveryResult::NoMatch;
                };
                found
            }
        };
        DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::cmvs_embed(),
        }])
    }

    fn getptr(&self, input: &dyn ScanInput) -> Option<usize> {
        let signature = pattern(GETPTR_SIGNATURE);
        let mut already: Vec<usize> = Vec::new();
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) =
                    find_enclosing_aligned_function(range, match_address, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                if !already.contains(&function) {
                    already.push(function);
                }
            }
        }
        already.last().copied()
    }

    fn getptr2(&self, input: &dyn ScanInput) -> Option<usize> {
        let signature = pattern(GETPTR2_SIGNATURE);
        let mut count: BTreeMap<usize, usize> = BTreeMap::new();
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(&byte1) = range.bytes.get(offset + 1) else {
                    continue;
                };
                if byte1 != 0x4a && byte1 != 0x45 {
                    continue;
                }
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) = find_enclosing_aligned_function(range, match_address, 0x900)
                else {
                    continue;
                };
                *count.entry(function).or_insert(0) += 1;
            }
        }
        let mut best: Option<(usize, usize)> = None;
        for (&address, &hits) in &count {
            if best.is_none_or(|(_, best_hits)| hits > best_hits) {
                best = Some((address, hits));
            }
        }
        let (address, hits) = best?;
        if hits == 2 { Some(address) } else { None }
    }

    pub fn discover_full(self, input: &dyn ScanInput, glyph: Option<usize>) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let mut candidates = Vec::new();
        if let Some(glyph) = glyph
            && let DiscoveryResult::Found(mut found) = self.discover_char(input, glyph)
        {
            candidates.append(&mut found);
        }
        if let DiscoveryResult::Found(mut found) = self.discover_embed(input) {
            candidates.append(&mut found);
        }
        DiscoveryResult::from_candidates(candidates)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/cmvs.rs"]
mod tests;
