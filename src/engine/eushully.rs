use crate::discovery::BytePattern;
use crate::embed::HookFontType;
use crate::engine::scan::{self, MAX_FUNCTION_SIZE};
use crate::filters::{
    FilterBuffer, char_filter_bytes, char_replacer_utf16, string_filter_bytes,
    string_replacer_bytes,
};
use crate::params::{HookParam, HookType};

use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};

pub const EUSHOLLY_EVIDENCE: &str = "AGERC.DLL";

pub const GDI_MODULE: &str = "gdi32.dll";
pub const EXTTEXT_A_SYMBOL: &str = "GetTextExtentPoint32A";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";
pub const EXTTEXT_W_SYMBOL: &str = "GetTextExtentPoint32W";

pub const KERNEL_MODULE: &str = "kernel32.dll";
pub const STRINGTYPE_SYMBOL: &str = "GetStringTypeExW";

pub const EUSHOLLY_EMBED_HOOK_FONT: HookFontType = HookFontType::F_MULTIBYTE_TO_WIDE_CHAR
    .union(HookFontType::F_GET_TEXT_EXTENT_POINT32_A)
    .union(HookFontType::F_GET_GLYPH_OUTLINE_A)
    .union(HookFontType::F_CREATE_FONT_A);

const TENMEI_SIG: &str = "c7 45 ?? 00 00 00 00 c7 45 ?? 00 00 00 00 c7 45 ?? 00 00 00 00 c7 45 ?? 00 00 00 00 c7 45 ?? 0f 00 00 00 c6 45 ?? 00 c6 45 ?? 01 c7 45 ?? 00 00 00 00 c7 45 ?? 00 00 00 00 c7 45 ?? 00 00 00 00 c7 45 ?? 0f 00 00 00 c6 45 ?? 00 c6 45 ?? 03";

const ARCGAME_MARKER: u32 = 0x5500_10c2;

const ARCGAME_MARKER_OFFSET: usize = 3;

const OTHER_HOOK_CALL_GAP: usize = 133;

pub fn tenmei_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_replacer_bytes(buffer, &[0xf0, 0x41, 0xf0, 0x43], &[0x81, 0x5c, 0x81, 0x5c]);
    string_filter_bytes(buffer, &[0xf0, 0x40]);
    char_filter_bytes(buffer, b'\n');
}

pub fn eushully_pc_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_replacer_utf16(buffer, 0xe001, 0x2014);
    char_replacer_utf16(buffer, 0xe003, 0x2014);
    char_replacer_utf16(buffer, 0xe000, 0x2026);
}

impl HookConfig {
    pub fn arc_game_engine() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ARCGameEngine",
            hook_type: HookType::USING_STRING
                .union(HookType::FIXING_SPLIT)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW)
                .union(HookType::EMBED_DYNA_SJIS),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn arc_game_engine_other() -> Self {
        Self {
            name: "ARCGameEngine_other",
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                ..Self::arc_game_engine().extraction
            },
            ..Self::arc_game_engine()
        }
    }

    pub fn tenmei() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TENMEI",
            hook_type: HookType::USING_STRING
                .union(HookType::USING_SPLIT)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(super::config::SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                indirect: None,
            }),
            filter: Some(tenmei_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn eushully_pc() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "eushully",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(eushully_pc_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn eushully_pc_ext_text() -> Self {
        Self {
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                ..Self::eushully_pc().extraction
            },
            ..Self::eushully_pc()
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

fn insert_eushully_hook(
    input: &dyn ScanInput,
    ext_text_a: usize,
    glyph: usize,
) -> Vec<HookCandidate> {
    let mut last_caller = 0usize;
    let mut last_call = 0usize;
    for range in input.ranges() {
        scan::iter_caller_address_after_int3(
            (range, input.readable_main_ranges()),
            Architecture::X86,
            ext_text_a,
            scan::CALLER_SEARCH_SIZE,
            scan::MEMORY_PADDING_OFFSET,
            |caller, call| {
                last_caller = caller;
                last_call = call;
                true
            },
        );
    }
    if last_caller == 0 {
        return Vec::new();
    }

    let mut this_caller = 0usize;
    let mut this_call = 0usize;
    let mut prev_call = 0usize;
    for range in input.ranges() {
        let stopped = scan::iter_caller_address_after_int3(
            (range, input.readable_main_ranges()),
            Architecture::X86,
            glyph,
            scan::CALLER_SEARCH_SIZE,
            scan::MEMORY_PADDING_OFFSET,
            |caller, call| {
                if call - prev_call == OTHER_HOOK_CALL_GAP {
                    this_caller = caller;
                    this_call = call;
                    return false;
                }
                prev_call = call;
                true
            },
        );
        if !stopped && this_caller != 0 {
            break;
        }
    }

    let owning = input
        .ranges()
        .iter()
        .find(|r| r.base <= last_caller && last_caller < r.base + r.bytes.len());
    if let Some(range) = owning {
        let start = last_caller - range.base;
        let mut end = last_call
            .checked_sub(range.base)
            .unwrap_or(range.bytes.len());
        end = end.min(range.bytes.len());
        let mut i = start;
        while i + 4 <= end {
            let dword = u32::from_le_bytes([
                range.bytes[i],
                range.bytes[i + 1],
                range.bytes[i + 2],
                range.bytes[i + 3],
            ]);
            if dword == ARCGAME_MARKER {
                last_caller = range.base + i + ARCGAME_MARKER_OFFSET;
                break;
            }
            i += 1;
        }
    }

    let mut out = Vec::new();
    out.push(HookCandidate {
        address: last_caller,
        config: HookConfig::arc_game_engine(),
    });

    if this_caller != 0 {
        out.push(HookCandidate {
            address: this_call,
            config: HookConfig::arc_game_engine_other(),
        });
    }
    out
}

fn tenmei(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(TENMEI_SIG);
    for range in input.ranges() {
        let Some(offset) = pattern.find(&range.bytes) else {
            continue;
        };
        let Some(match_addr) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(addr) =
            super::scan::find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };
        return Some(HookCandidate {
            address: addr,
            config: HookConfig::tenmei(),
        });
    }
    None
}

fn pchooks(
    input: &dyn ScanInput,
    string_type: Option<usize>,
    ext_text_w: Option<usize>,
) -> Vec<HookCandidate> {
    let _ = input;
    let mut out = Vec::new();
    if let Some(address) = string_type {
        out.push(HookCandidate {
            address,
            config: HookConfig::eushully_pc(),
        });
    }
    if let Some(address) = ext_text_w {
        out.push(HookCandidate {
            address,
            config: HookConfig::eushully_pc_ext_text(),
        });
    }
    out
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EushullyAdapter;

impl EushullyAdapter {
    pub const fn name(self) -> &'static str {
        "Eushully"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file(EUSHOLLY_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        ext_text_a: Option<usize>,
        glyph: Option<usize>,
        string_type: Option<usize>,
        ext_text_w: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = match (ext_text_a, glyph) {
            (Some(ext_text_a), Some(glyph)) => insert_eushully_hook(input, ext_text_a, glyph),
            (_, _) => Vec::new(),
        };
        if let Some(candidate) = tenmei(input) {
            candidates.push(candidate);
        }

        if candidates.is_empty() {
            candidates = pchooks(input, string_type, ext_text_w);
        }
        DiscoveryResult::from_candidates(candidates)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/eushully.rs"]
mod tests;
