use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_char_replacer_bytes, string_filter_between_bytes};
use crate::params::HookParam;
use crate::params::HookType;
use crate::stringutils;
use crate::text::TextReadOptions;

const FILE_EVIDENCE: &str = "voice/*.pck";

const ANIM1_SIG: &str = "C7 45 FC 01 00 00 00 8B 4D 10 51 8D 8D 40 7E FF FF";

const ANIM2_SIG: &str = "C7 45 FC 01 00 00 00 8B 45 10 50 8D 8D AC 7E FF FF";

const ANIM3_SIG: &str = "CC 55 8B EC 81 EC ?? ?? ?? ?? A1 ?? ?? ?? ?? 33 C5 89 45 E8";

pub fn anim2_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let replaced = stringutils::re_sub_ansi(buffer.as_bytes(), hp, r"@\[(.*?):(.*?)\]", Some(1));
    buffer.assign_bytes(&replaced);
}

pub fn anim3_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_between_bytes(buffer, b"\x81\x40", b"@m");
    string_filter_between_bytes(buffer, b"\x81\x40", b"@n");
    string_char_replacer_bytes(buffer, b"@b", b' ');
    string_char_replacer_bytes(buffer, b"\x81\x42", b'.');
    string_char_replacer_bytes(buffer, b"\x81\x48", b'?');
    string_char_replacer_bytes(buffer, b"\x81\x49", b'!');
}

impl HookConfig {
    fn anim() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Anim",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_OVERWRITE
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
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

    fn anim2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Anim2",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_OVERWRITE
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(anim2_filter),
            text_fun: None,
            line_separator: &[b'@' as u16, b'n' as u16],
        }
    }

    fn anim3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Anim3",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(anim3_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AnimAdapter;

impl AnimAdapter {
    pub const fn name(self) -> &'static str {
        "Anim"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::File(FILE_EVIDENCE), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn first_match(input: &dyn ScanInput, sig: &BytePattern) -> Option<usize> {
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = sig.find(&range.bytes) {
                return range.base.checked_add(offset);
            }
        }
        None
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let anim1 = BytePattern::must_parse(ANIM1_SIG);
        let anim2 = BytePattern::must_parse(ANIM2_SIG);
        let anim3 = BytePattern::must_parse(ANIM3_SIG);
        let mut candidates = Vec::new();

        if let Some(m) = Self::first_match(input, &anim1) {
            candidates.push(HookCandidate {
                address: m + 10,
                config: HookConfig::anim(),
            });
        } else if let Some(m) = Self::first_match(input, &anim2) {
            candidates.push(HookCandidate {
                address: m + 10,
                config: HookConfig::anim2(),
            });
        }

        if let Some(m) = Self::first_match(input, &anim3) {
            candidates.push(HookCandidate {
                address: m + 1,
                config: HookConfig::anim3(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/anim.rs"]
mod tests;
