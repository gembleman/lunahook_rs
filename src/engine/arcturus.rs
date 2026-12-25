use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::HookParam;
use crate::params::HookType;
use crate::stringutils;
use crate::text::TextReadOptions;

const FILE_EVIDENCE: [&str; 3] = ["advdata/voice.dat", "advdata/mes/*.mes", "advdata/se/*.pcm"];

const H1_SIG: &str = "57 E8 ?? ?? ?? ?? 83 C4 04 85 C0 75 ?? 8A 07 3C 20 7C ?? 3C 7F 7D ?? 0F BE C0 8D 0C 45 ?? ?? ?? ?? 51 E8 ?? ?? ?? ??";

const H2_SIG: &str =
    "8B 44 24 04 56 8B 74 24 0C 8A 0E 84 C9 74 ?? ?? 80 F9 24 75 ?? 8A 4E 01 46 80 F9 6E 75 ??";

pub fn arcturus2_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let s = buffer.as_bytes();
    let s = stringutils::re_sub_bytes(s, r"\x81\x6f(.*?)\x81\x5e(.*?)\x81\x70", "$2");
    let s = stringutils::re_sub_ansi(&s, hp, r"@c\d(.*?)@c", Some(1));
    let s = stringutils::re_sub_bytes(&s, r"[\r\n]+(\x81\x40)*", "");
    buffer.assign_bytes(&s);
}

impl HookConfig {
    fn arcturus() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Arcturus",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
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

    fn arcturus2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Arcturus2",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(arcturus2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArcturusAdapter;

impl ArcturusAdapter {
    pub const fn name(self) -> &'static str {
        "Arcturus"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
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
        let h1 = BytePattern::must_parse(H1_SIG);
        let h2 = BytePattern::must_parse(H2_SIG);
        let mut h1_addr: Option<usize> = None;
        let mut h2_addr: Option<usize> = None;
        for range in input.ranges().iter().filter(|r| r.executable) {
            if h1_addr.is_none()
                && let Some(offset) = h1.find(&range.bytes)
            {
                h1_addr = range.base.checked_add(offset);
            }
            if h2_addr.is_none()
                && let Some(offset) = h2.find(&range.bytes)
            {
                h2_addr = range.base.checked_add(offset);
            }
        }

        let h1_addr = match h1_addr {
            Some(raw) => input
                .ranges()
                .iter()
                .filter(|r| r.executable)
                .filter_map(|r| find_enclosing_aligned_function(r, raw, 0x20))
                .next(),
            None => None,
        };
        let mut candidates = Vec::new();
        if let Some(address) = h1_addr {
            candidates.push(HookCandidate {
                address,
                config: HookConfig::arcturus(),
            });
        }
        if let Some(address) = h2_addr {
            candidates.push(HookCandidate {
                address,
                config: HookConfig::arcturus2(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(ArcturusAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/arcturus.rs"]
mod tests;
