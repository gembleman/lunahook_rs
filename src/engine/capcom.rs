use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::{find_enclosing_aligned_function, find_push_imm32_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

const STRING_SIGNATURE: &[u8] = &[
    0x82, 0xB1, 0x82, 0xEA, 0x88, 0xC8, 0x8F, 0xE3, 0x83, 0x76, 0x83, 0x62, 0x83, 0x56, 0x83, 0x85,
    0x82, 0xC5, 0x82, 0xAB, 0x82, 0xDC, 0x82, 0xB9, 0x82, 0xF1, 0x81, 0x42, 0x0A, 0x00,
];

pub const EVIDENCE: &str = "nativeDX11x64\\archive\\*.arc";

const STRING_FILE_INFO: &str = "CAPCOM CO., LTD.";

const ALIGN_WINDOW: usize = 0x40;

fn pattern(bytes: &[u8]) -> BytePattern {
    BytePattern::from_bytes_mask(bytes, &vec![u8::MAX; bytes.len()])
        .expect("CAPCOM signature is a non-empty pattern")
}

impl HookConfig {
    pub fn capcom() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "CAPCOM",
            hook_type: HookType::CODEC_UTF32.union(HookType::USING_CHAR),
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::R8),
                encoding: SourceEncoding::Utf32,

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
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CapcomAdapter;

impl CapcomAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "CAPCOM"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            check(&CheckBy::file(EVIDENCE), input)
                && check(&CheckBy::StringFileInfo(STRING_FILE_INFO), input)
        })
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

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let pattern = pattern(STRING_SIGNATURE);

        let mut string_addr = None;
        for range in input.ranges() {
            if let Some(offset) = pattern.find(&range.bytes) {
                string_addr = range.base.checked_add(offset);
                break;
            }
        }
        let Some(string_addr) = string_addr else {
            return DiscoveryResult::NoMatch;
        };

        let mut candidates: Vec<HookCandidate> = Vec::new();
        for range in input.ranges() {
            let end = range
                .base
                .checked_add(range.bytes.len())
                .unwrap_or(range.base);
            let mut from = range.base;
            while let Some(push) = find_push_imm32_in_range(range, string_addr, from, end) {
                if let Some(function) = find_enclosing_aligned_function(range, push, ALIGN_WINDOW)
                    && !candidates.iter().any(|c| c.address == function)
                {
                    candidates.push(HookCandidate {
                        address: function,
                        config: HookConfig::capcom(),
                    });
                }
                let Some(next) = push.checked_add(1) else {
                    break;
                };
                from = next;
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(CapcomAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/capcom.rs"]
mod tests;
