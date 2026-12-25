use super::check::{CheckBy, check};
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

const LIVECAPTIONS_SIGNATURE: [u8; 23] = [
    0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xd9, 0xe8, XX, XX, XX, XX, 0x48, 0x8b, 0xc3,
    0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask)
        .expect("livecaptions signature is a non-empty pattern")
}

pub fn livecaptions_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    {
        if context.rdx == 0 || context.r8 == 0 {
            return;
        }
        let Some(bytes) = crate::engine::safe_read::bytes(context.rdx, context.r8) else {
            return;
        };
        buffer.assign_bytes(&bytes);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, _hp, buffer, _split);
    }
}

impl HookConfig {
    const fn livecaptions() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "LiveCaptions",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::FULL_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(livecaptions_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LivecaptionsAdapter;

impl LivecaptionsAdapter {
    pub const RUNTIME_MODULE: &'static str = "vcruntime140_app.dll";
    pub const SPEECH_MODULE: &'static str =
        "Microsoft.CognitiveServices.Speech.extension.embedded.sr.dll";

    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "LiveCaptions"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        let _ = check(&self.check_by(), input);
        DetectionResult::NoMatch
    }

    pub fn detect_with_scan(self, input: &dyn ScanInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        let has_runtime = input.has_module(Self::RUNTIME_MODULE);
        let has_speech = input.has_module(Self::SPEECH_MODULE);
        if has_runtime && has_speech {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(|_| false)
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let signature = pattern(&LIVECAPTIONS_SIGNATURE);
        let mut candidates = Vec::new();
        for range in module_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if !call_target_is_jmp_stub(&range, match_address) {
                    continue;
                }
                candidates.push(HookCandidate {
                    address: match_address,
                    config: HookConfig::livecaptions(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn call_target_is_jmp_stub(range: &ScanRange, match_address: usize) -> bool {
    let Some(rel_idx) = match_address
        .checked_sub(range.base)
        .and_then(|i| i.checked_add(10))
    else {
        return false;
    };
    let Some(rel_bytes) = range.bytes.get(rel_idx..rel_idx + 4) else {
        return false;
    };
    let rel = i32::from_le_bytes(rel_bytes.try_into().expect("4-byte slice"));
    let Some(end) = match_address.checked_add(14) else {
        return false;
    };
    let target = end.wrapping_add(rel as i64 as usize);
    let Some(target_idx) = target.checked_sub(range.base) else {
        return false;
    };
    range.bytes.get(target_idx..target_idx + 2) == Some(&[0xff, 0x25])
}

super::impl_engine_adapter!(LivecaptionsAdapter, scan);

fn module_ranges(input: &dyn ScanInput) -> Vec<ScanRange> {
    let mut source: Vec<ScanRange> = input
        .ranges()
        .iter()
        .filter(|range| range.is_module(LivecaptionsAdapter::SPEECH_MODULE))
        .cloned()
        .collect();
    source.sort_by_key(|range| range.base);
    let Some(mut cursor) = source
        .iter()
        .find_map(|range| range.module_base())
        .map(|base| base.saturating_add(0x1000))
        .or_else(|| source.first().map(|range| range.base))
    else {
        return Vec::new();
    };
    let mut merged: Vec<ScanRange> = Vec::new();
    for mut range in source {
        let Some(end) = range.base.checked_add(range.bytes.len()) else {
            break;
        };
        if end <= cursor {
            continue;
        }
        if range.base < cursor {
            let offset = cursor - range.base;
            range.bytes = range.bytes[offset..].to_vec().into();
            range.base = cursor;
        }
        if range.base != cursor || !range.executable {
            break;
        }
        cursor = range.base + range.bytes.len();
        if let Some(previous) = merged.last_mut() {
            std::sync::Arc::make_mut(&mut previous.bytes).extend_from_slice(&range.bytes);
        } else {
            merged.push(range);
        }
    }
    merged
}
#[cfg(test)]
#[path = "../../tests/unit/engine/livecaptions.rs"]
mod tests;
