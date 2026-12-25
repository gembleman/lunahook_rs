use super::check::{CheckBy, FileEvidence, check};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, first_success, resolve_scan_match,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::params::HookType;
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

const KRKRZ64_SIGNATURE: [u8; 27] = [
    0x41, 0x0f, 0xb7, 0x44, 0x24, 0x04, 0x89, 0x43, 0x20, 0x41, 0x0f, 0xb7, 0x44, 0x24, 0x06, 0x89,
    0x43, 0x24, 0x41, 0x0f, 0xbf, 0x44, 0x24, 0x0c, 0x89, 0x43, 0x14,
];

const KRKRZ64_PROLOGUE: [u8; 4] = [0xcc, 0xcc, 0xcc, 0xcc];

const KRKRZ64_BACK_RANGE: usize = 0x1000;

const KIRIKIRI_Z_SIGNATURE: [u8; 36] = [
    0xcc, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89, 0x54, 0x24, 0x10, 0x53, 0x56, 0x57, 0x41, 0x54,
    0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xec, 0x40, 0x48, 0xc7, 0x44, 0x24, 0x30, 0xfe,
    0xff, 0xff, 0xff, 0xff,
];

impl HookConfig {
    const fn kirikiri_common(name: &'static str) -> Self {
        Self {
            architecture: Architecture::X64,
            name,
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Rcx),
                encoding: SourceEncoding::Utf16,

                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Indirect { index: 0x18 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub const fn krkrz64() -> Self {
        Self::kirikiri_common("krkrz64")
    }

    pub const fn kirikiri_z() -> Self {
        Self::kirikiri_common("KiriKiriZ")
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KirikiriAdapter;

impl KirikiriAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "krkrz64"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(kirikiri_custom_check)
    }

    pub fn krkrz64_signature(self) -> BytePattern {
        BytePattern::from_bytes_mask(&KRKRZ64_SIGNATURE, &[u8::MAX; KRKRZ64_SIGNATURE.len()])
            .expect("krkrz64 signature is a non-empty exact pattern")
    }

    pub fn kirikiri_z_signature(self) -> BytePattern {
        BytePattern::from_bytes_mask(
            &KIRIKIRI_Z_SIGNATURE,
            &[u8::MAX; KIRIKIRI_Z_SIGNATURE.len()],
        )
        .expect("KiriKiriZ signature is a non-empty exact pattern")
    }

    pub const fn krkrz64_config(self) -> HookConfig {
        HookConfig::krkrz64()
    }

    pub const fn kirikiri_z_config(self) -> HookConfig {
        HookConfig::kirikiri_z()
    }

    pub const fn krkrz64_resolution(self) -> AddressResolution {
        AddressResolution::ReverseScanPrologue {
            prologue: &KRKRZ64_PROLOGUE,
            back_range: KRKRZ64_BACK_RANGE,
            constant: 4,
        }
    }

    pub const fn kirikiri_z_resolution(self) -> AddressResolution {
        AddressResolution::MatchPlusConstant { constant: 1 }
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
        first_success([
            Box::new(|| self.discover_krkrz64(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| self.discover_kirikiri_z(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }

    fn discover_krkrz64(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pattern = self.krkrz64_signature();
        for range in executable_ranges(input) {
            if let Some(address) = first_resolved(range, &pattern, self.krkrz64_resolution()) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: self.krkrz64_config(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_kirikiri_z(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pattern = self.kirikiri_z_signature();
        for range in executable_ranges(input) {
            let window = rel_addr_window(range);
            for offset in pattern.scan(&range.bytes[..window]) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) =
                    resolve_scan_match(self.kirikiri_z_resolution(), range, match_address)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: self.kirikiri_z_config(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

fn rel_addr_window(range: &ScanRange) -> usize {
    range.bytes.len().min(X64_MAX_REL_ADDR)
}

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}

pub fn kirikiri_custom_check(input: &dyn DetectionInput) -> bool {
    FileEvidence::parse("*.xp3").matches_any(input)
        || super::check::resource_contains(input, "TVP(KIRIKIRI)")
}

fn first_resolved(
    range: &ScanRange,
    pattern: &BytePattern,
    resolution: AddressResolution,
) -> Option<usize> {
    for offset in pattern.scan(&range.bytes) {
        let match_address = range.base.checked_add(offset)?;
        if let Some(address) = resolve_scan_match(resolution, range, match_address) {
            return Some(address);
        }
    }
    None
}

super::impl_engine_adapter!(KirikiriAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/kirikiri.rs"]
mod tests;
