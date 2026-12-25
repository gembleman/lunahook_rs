use super::check::{CheckBy, check};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, resolve_scan_match,
};
use super::scan::MAX_FUNCTION_SIZE;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SIGNATURE: [u8; 13] = [
    0xba, 0x08, 0xff, 0x00, 0x00, 0x41, 0xb8, 0x1c, 0x20, 0x00, 0x00, 0x66, 0x90,
];

impl HookConfig {
    pub const fn typemoon() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "typemoon",
            hook_type: HookType::CODEC_UTF16
                .union(HookType::USING_STRING)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::R8),
                SourceEncoding::Utf16,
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
pub struct TypemoonAdapter;

impl TypemoonAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "typemoon"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("data*.hfa")
    }

    pub fn signature(self) -> BytePattern {
        BytePattern::from_bytes_mask(&SIGNATURE, &[u8::MAX; SIGNATURE.len()])
            .expect("TYPEMOON signature is a non-empty exact pattern")
    }

    pub const fn config(self) -> HookConfig {
        HookConfig::typemoon()
    }

    pub const fn resolution(self) -> AddressResolution {
        AddressResolution::EnclosingAlignedFunction {
            back_range: MAX_FUNCTION_SIZE,
        }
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
        let pattern = self.signature();
        for range in input.ranges().iter().filter(|range| range.executable) {
            for offset in pattern.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(address) = resolve_scan_match(self.resolution(), range, match_address)
                else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: self.config(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    pub fn extraction_spec(self) -> ExtractionSpec {
        self.config().extraction
    }
}

super::impl_engine_adapter!(TypemoonAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/typemoon.rs"]
mod tests;
