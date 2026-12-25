use std::sync::Mutex;

use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

pub const BISHOP1_SIG: &str =
    "55 8B EC 8B 45 08 81 3D ?? ?? ?? ?? A4 03 00 00 ?? ?? A9 00 00 FF FF";

pub const BISHOP2_EMBED_SIG: &str = "53 8B 5C 24 0C 56 8B F7 E8 ?? ?? ?? ?? D9 EE DD 9F ?? ?? ?? ?? 8B C3 DB 44 24 0C 8D 50 02 DD 9F ?? ?? ?? ?? 66 8B 08 83 C0 02 66 85 C9";

const ESCAPE_PREFIX_UNITS: usize = 2;

static BISHOP_ESCAPE_PREFIX: Mutex<Vec<u16>> = Mutex::new(Vec::new());

pub fn bishop_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    let rest: Vec<u16> = if units.first() == Some(&(b'\\' as u16)) {
        let prefix_len = units.len().min(ESCAPE_PREFIX_UNITS);
        let prefix = units[..prefix_len].to_vec();
        if let Ok(mut guard) = BISHOP_ESCAPE_PREFIX.lock() {
            *guard = prefix;
        }
        units[prefix_len..].to_vec()
    } else {
        if let Ok(mut guard) = BISHOP_ESCAPE_PREFIX.lock() {
            guard.clear();
        }
        units.into_owned()
    };
    let filtered = crate::stringutils::re_sub_utf16(&rest, r"\\n(　)*", "");
    buffer.assign_utf16(&filtered);
}

pub(crate) fn bishop_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let slot_address = context.stack_slot_address(2)?;
    let prefix = BISHOP_ESCAPE_PREFIX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let mut units = prefix;
    units.extend(crate::engine::willplus_x86::translated_utf16(translated));
    let bytes = crate::engine::willplus_x86::utf16_null_terminated_bytes(&units);
    Some(EmbedWrite::memory(slot_address, bytes))
}

impl HookConfig {
    pub fn bishop1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "bishop",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn bishop2_embed() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "bishop",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::EMBED_ABLE,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(bishop_filter),
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BishopAdapter;

impl BishopAdapter {
    pub const fn name(self) -> &'static str {
        "Bishop"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("GRAPHICS/PACK.PK").matches_any(input)
                || FileEvidence::parse("GRAPHICS\\PACK.PK").matches_any(input)
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let match_bishop = FileEvidence::parse("GRAPHICS/PACK.PK").matches_any(input)
            || FileEvidence::parse("GRAPHICS\\PACK.PK").matches_any(input);

        if match_bishop {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(BISHOP1_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::bishop1(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(BishopAdapter, certain);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Bishop2Adapter;

impl Bishop2Adapter {
    pub const fn name(self) -> &'static str {
        "Bishop2"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("*.bsa")
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("*.bsa").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(BISHOP2_EMBED_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::bishop2_embed(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(Bishop2Adapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/bishop.rs"]
mod tests;
