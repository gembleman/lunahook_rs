use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const FILE_EVIDENCE: [&str; 5] = [
    "bgm/*.wdt",
    "eve/*.sdt",
    "gra/*.gdt",
    "se/*.wdt",
    "voice/*.wdt",
];

const SIG: &str = "83 EC ?? 53 56 57 8B 7C 24 ?? 8B F1 8A 17 80 FA 81 75 ?? 80 7F 01 40 75 ?? 8B 86 ?? ?? ?? ?? 5F 83 C0 18";

impl HookConfig {
    fn pinpai() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Pinpai",
            hook_type: HookType::USING_CHAR | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(pinpai_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn pinpai_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes();
    if s == b"\x83\xcb" || s == b"\x83\xca" {
        buffer.clear();
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PinpaiAdapter;

impl PinpaiAdapter {
    pub const fn name(self) -> &'static str {
        "Pinpai"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = FILE_EVIDENCE
            .iter()
            .map(|p| FileEvidence::parse(p))
            .collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config: HookConfig::pinpai(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(PinpaiAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/pinpai.rs"]
mod tests;
