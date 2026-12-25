use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const GATE_FILES: &[&str] = &["voice*.pak", "voice.pak", "data.pak", "data*.pak"];

const PROBE: &str = "KaraokeMesPutCt %d, MojiCt %d";

const SIG: &str = "8B 0D ?? ?? ?? ?? 89 44 24 ?? A1 ?? ?? ?? ?? 89 4C 24 ?? 89 44 24 ??";

const HOOK_OFFSET: usize = 15;

pub fn broccoli_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes() == b"\\" {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn broccoli() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Broccoli",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(broccoli_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BroccoliAdapter;

impl BroccoliAdapter {
    pub const fn name(self) -> &'static str {
        "Broccoli"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = GATE_FILES.iter().map(|p| FileEvidence::parse(p)).collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let probe = BytePattern::from_bytes_mask(PROBE.as_bytes(), &vec![u8::MAX; PROBE.len()])
            .expect("probe pattern matches its length");
        if !input
            .ranges()
            .iter()
            .filter(|r| r.executable)
            .any(|r| probe.find(&r.bytes).is_some())
        {
            return DiscoveryResult::NoMatch;
        }
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(hook) = addr.checked_add(HOOK_OFFSET) else {
                    continue;
                };
                if hook < range.base || hook >= range.base + range.bytes.len() {
                    continue;
                }
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: hook,
                    config: HookConfig::broccoli(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(BroccoliAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/broccoli.rs"]
mod tests;
