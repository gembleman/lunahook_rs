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
use crate::filters::{FilterBuffer, string_filter_between_bytes};
use crate::params::{HookParam, HookType};

const STRING_ERR: &[u8] = b"err:mesbuf %s\0";

const STRING_CID: &[u8] = b"CID_%s\0";

fn pattern_for(bytes: &[u8]) -> BytePattern {
    BytePattern::from_bytes_mask(bytes, &vec![u8::MAX; bytes.len()])
        .expect("splushwave string pattern is non-empty")
}

pub fn splushwave_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes().first() == Some(&b'#') {
        buffer.clear();
        return;
    }
    string_filter_between_bytes(buffer, b"[", b"]");
}

impl HookConfig {
    pub fn splushwave() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "splushwave",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(splushwave_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SplushwaveAdapter;

impl SplushwaveAdapter {
    pub const fn name(self) -> &'static str {
        "splushwave"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        let config = HookConfig::splushwave();
        for haystack in [STRING_ERR, STRING_CID] {
            let pat = pattern_for(haystack);
            for range in input.ranges().iter() {
                for offset in pat.scan(&range.bytes) {
                    let Some(addr) = range.base.checked_add(offset) else {
                        continue;
                    };

                    let Some(push) = find_push_imm32_in_range(
                        range,
                        addr,
                        range.base,
                        range.base + range.bytes.len(),
                    ) else {
                        continue;
                    };

                    let Some(func) = find_enclosing_aligned_function(range, push, 0x800) else {
                        continue;
                    };
                    candidates.push(HookCandidate {
                        address: func,
                        config,
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(SplushwaveAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/splushwave.rs"]
mod tests;
