use super::check::{CheckBy, check, resource_contains};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

const XX: u8 = 0x11;

const KINCAID_SIGNATURE: [u8; 32] = [
    0x48, 0x8b, 0xf0, 0xba, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8b, 0xcf, 0xe8, XX, XX, XX, XX, 0x8d,
    0x58, 0xff, 0xba, 0x02, 0x00, 0x00, 0x00, 0x48, 0x8b, 0xcf, 0xe8, XX, XX, XX, XX,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("Kincaid signature is a non-empty pattern")
}

#[cfg(target_arch = "x86_64")]
fn read_c_string(ptr: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE)
}

pub fn kincaid_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    {
        let retaddr = unsafe { *context.stack };
        if retaddr & 0xFFFF_FFFF == 0xFFFF_FFFF {
            let bytes = read_c_string(context.rax);
            buffer.assign_bytes(&bytes);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, _hp, buffer, _split);
    }
}

impl HookConfig {
    const fn kincaid() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Kincaid",
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF8),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rax),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(kincaid_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KincaidAdapter;

impl KincaidAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "Kincaid"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(|input| {
            resource_contains(input, "Cookiedraggy")
                || resource_contains(input, "The Adventures of Kincaid")
        })
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let signature = pattern(&KINCAID_SIGNATURE);
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(address) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::kincaid(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(KincaidAdapter);

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}
#[cfg(test)]
#[path = "../../tests/unit/engine/kincaid.rs"]
mod tests;
