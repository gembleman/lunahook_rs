use super::check::{CheckBy, check};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, resolve_scan_match,
};
use super::scan::{MAX_FUNCTION_SIZE, reverse_find_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::re_match_bytes;

const XX: u8 = 0x11;

const ARTEMIS_64X_SIGNATURE: [u8; 20] = [
    0x0f, 0xb6, 0xc2, 0x83, 0xf0, 0x20, 0x2d, 0xa1, 0x00, 0x00, 0x00, 0x83, 0xf8, 0x3c, 0x0f, 0x83,
    XX, XX, XX, XX,
];

const ARTEMIS_64X_PROLOGUE: [u8; 4] = [0xcc, 0xcc, 0x48, 0x89];

const ARTEMIS_HOOK_SIGNATURE: [u8; 42] = [
    0x41, 0x0f, 0xb6, 0xc1, 0x83, 0xf0, 0x20, 0x2d, 0xa1, 0x00, 0x00, 0x00, 0x41, 0x8b, XX, 0x83,
    0xf8, 0x3c, 0x0f, 0x92, 0xc1, 0xeb, XX, 0x83, 0xf8, 0x01, 0x75, 0x1a, 0x41, 0x8d, 0x41, 0x5f,
    0x3c, 0x53, 0x76, XX, 0x41, 0x80, 0xf9, 0x8e, 0x74, XX,
];

const ARTEMIS_HOOK2_SIGNATURE: [u8; 41] = [
    0x48, 0x89, 0x5c, 0x24, 0x20, 0x55, 0x56, 0x57, 0x48, 0x83, 0xec, XX, 0x48, 0x8b, 0x05, XX, XX,
    XX, XX, 0x48, 0x33, 0xc4, 0x48, 0x89, 0x44, 0x24, XX, 0x48, 0x8b, 0xfa, 0x48, 0x8b, 0xd9, 0x48,
    0x8b, 0x01, 0x80, 0x3a, 0x0a, 0x75, 0x0d,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("Artemis signature is a non-empty pattern")
}

pub fn artemis_filtercommon(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if crate::filters::is_utf8(buffer) {
        let s = buffer.as_bytes();
        if s == "「」（）『』".as_bytes() || s == "　".as_bytes() {
            buffer.clear();
            return;
        }
    } else {
        let s = buffer.as_bytes();
        if s == b"\x81\x75\x81\x76\x81\x69\x81\x6a\x81\x77\x81\x78" || s == b"\x81\x40" {
            buffer.clear();
            return;
        }
    }
    let s = buffer.as_bytes();
    if re_match_bytes(s, r"\d+") {
        buffer.clear();
    }
}

pub fn artemis_utf8_type_checker(_buffer: &mut FilterBuffer, _hp: &HookParam) {}

impl HookConfig {
    const fn artemis_64x() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Artemis64x",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(artemis_filtercommon),
            text_fun: None,
            line_separator: &[],
        }
    }

    const fn artemis_hook() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Artemis",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::R8),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(artemis_utf8_type_checker),
            text_fun: None,
            line_separator: &[],
        }
    }

    const fn artemis_hook2() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Artemis",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(artemis_utf8_type_checker),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArtemisAdapter;

impl ArtemisAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "Artemis"
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("*.pfs")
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
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let mut candidates = Vec::new();
        if let DiscoveryResult::Found(mut found) = self.discover_artemis_64x(input) {
            candidates.append(&mut found);
        }
        match self.discover_hook(input) {
            DiscoveryResult::Found(mut found) => candidates.append(&mut found),
            DiscoveryResult::NoMatch => {
                if let DiscoveryResult::Found(mut found) = self.discover_hook2(input) {
                    candidates.append(&mut found);
                }
            }
            DiscoveryResult::Unsupported { .. } => {}
        }
        DiscoveryResult::from_candidates(candidates)
    }

    fn discover_artemis_64x(self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(&ARTEMIS_64X_SIGNATURE);
        let prologue = pattern(&ARTEMIS_64X_PROLOGUE);
        let mut candidates = Vec::new();
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = reverse_find_in_range(&prologue, range, match_address, 0x200)
                    .and_then(|pad| pad.checked_add(2))
                {
                    candidates.push(HookCandidate {
                        address,
                        config: HookConfig::artemis_64x(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }

    fn discover_hook(self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(&ARTEMIS_HOOK_SIGNATURE);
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
                        config: HookConfig::artemis_hook(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_hook2(self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(&ARTEMIS_HOOK2_SIGNATURE);
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: match_address,
                    config: HookConfig::artemis_hook2(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ArtemisAdapter);

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}
#[cfg(test)]
#[path = "../../tests/unit/engine/artemis.rs"]
mod tests;
