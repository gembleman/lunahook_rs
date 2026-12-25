use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{
    FilterBuffer, char_filter_bytes, string_char_replacer_bytes, string_filter_between_bytes,
    string_filter_bytes,
};
use crate::params::{HookParam, HookType};

const SIG_1: &str = "90 55 57 31 ED 56 53 83 EC 3C";
const SIG_2: &str = "0F B6 04 18 89 74 24 04 43 89 44 24 08";

pub fn onscripterru_common_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_char_replacer_bytes(buffer, b"{n}", b' ');
    string_filter_between_bytes(buffer, b"{c:", b":");
    string_filter_between_bytes(buffer, b"{e:", b":");
    string_filter_between_bytes(buffer, b"{f:", b":");
    string_filter_bytes(buffer, b"{i:");
    string_filter_between_bytes(buffer, b"{p:", b"}");
    char_filter_bytes(buffer, b'}');
    string_filter_between_bytes(buffer, b"[", b"]");
}

pub fn onscripterru1_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let bytes = buffer.as_bytes();
    if bytes.is_empty() || bytes[0] == b':' || bytes.get(1) == Some(&b'{') {
        buffer.clear();
        return;
    }
    onscripterru_common_filter(buffer, hp);
    char_filter_bytes(buffer, b'`');
}

pub fn onscripterru2_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let bytes = buffer.as_bytes().to_vec();
    let Some(open) = bytes.iter().position(|&b| b == b'`') else {
        return;
    };
    let Some(close_rel) = bytes[open + 1..].iter().position(|&b| b == b'`') else {
        return;
    };
    let close = open + 1 + close_rel;
    buffer.assign_bytes(&bytes[open + 1..close]);
    onscripterru_common_filter(buffer, hp);
}

impl HookConfig {
    pub fn onscripterru1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ONScripter-RU1",
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF8),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(onscripterru1_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn onscripterru2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ONScripter-RU2",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::KNOWN_UNSTABLE),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esi),
                indirect: None,
            }),
            filter: Some(onscripterru2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ONScripterruAdapter;

impl ONScripterruAdapter {
    pub const fn name(self) -> &'static str {
        "ONScripterru"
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
        for (sig, plus_one, config) in [
            (SIG_1, true, HookConfig::onscripterru1()),
            (SIG_2, false, HookConfig::onscripterru2()),
        ] {
            let pat = BytePattern::must_parse(sig);
            for range in input.ranges().iter().filter(|r| r.executable) {
                for offset in pat.scan(&range.bytes) {
                    let Some(addr) = range.base.checked_add(offset) else {
                        continue;
                    };
                    let address = if plus_one { addr.wrapping_add(1) } else { addr };
                    candidates.push(HookCandidate { address, config });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(ONScripterruAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/onscripterru.rs"]
mod tests;
