use super::check::{CheckBy, check};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, resolve_scan_match,
};
use super::scan::{MAX_FUNCTION_SIZE, find_xref_reverse_checkcallop};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, char_filter_utf16, string_filter_between_utf16};
use crate::params::{HookParam, HookType};

const XX: u8 = 0x11;

const BGI_1_SIGNATURE: [u8; 12] = [
    0xbb, 0xe9, 0xfd, 0x00, 0x00, 0xe8, XX, 0xbb, 0xa4, 0x03, 0x00, 0x00,
];

const BGI_2_SIGNATURE: [u8; 20] = [
    0x0f, 0xb6, 0x43, 0x01, 0x0d, 0x00, 0xf0, 0x00, 0x00, 0xeb, XX, 0x0f, 0xb6, 0x43, 0x01, 0x0d,
    0x00, 0xef, 0x00, 0x00,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("BGI signature is a non-empty pattern")
}

pub fn bgi7_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_filter_utf16(buffer, 0x0001);
    char_filter_utf16(buffer, 0x0002);
    char_filter_utf16(buffer, 0x0003);
    char_filter_utf16(buffer, 0x0004);
    char_filter_utf16(buffer, 0x0005);
    char_filter_utf16(buffer, 0x000a);
    char_filter_utf16(buffer, 0x25bc);
    string_filter_between_utf16(buffer, &['<' as u16], &['>' as u16]);
}

impl HookConfig {
    const fn bgi_1() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "BGI",
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF16),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(bgi7_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    const fn bgi_2() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "BGI",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rax),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(bgi7_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BgiAdapter;

impl BgiAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "BGI"
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(&["bgi.*", "sysgrp.arc"])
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
        match self.discover_attach2(input) {
            DiscoveryResult::NoMatch => self.discover_attach1(input),
            found_or_unsupported => found_or_unsupported,
        }
    }

    fn discover_attach2(self, input: &dyn ScanInput) -> DiscoveryResult {
        for range in executable_ranges(input) {
            let signature = pattern(&BGI_2_SIGNATURE);
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function_start) = resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) else {
                    continue;
                };

                let xrefs = find_xref_reverse_checkcallop(
                    range,
                    function_start,
                    range.base,
                    range.base + range.bytes.len(),
                    0xe8,
                );
                if xrefs.len() != 1 {
                    continue;
                }
                if let Some(address) = xrefs[0].checked_add(5) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::bgi_2(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_attach1(self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(&BGI_1_SIGNATURE);
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::bgi_1(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(BgiAdapter);

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}
#[cfg(test)]
#[path = "../../tests/unit/engine/bgi.rs"]
mod tests;
