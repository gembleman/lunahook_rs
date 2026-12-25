use std::sync::atomic::{AtomicU8, Ordering};

use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::pipeline::extract_without_text_fun;
use super::scan::{
    find_enclosing_aligned_function, find_iat_call_or_mov, find_xref_reverse_checkcallop,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::install::ProcessMemoryReader;
use crate::params::HookType;
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

pub const UNIVUI_MODULE: &str = "UnivUI.dll";
pub const GET_CACHED_FONT_SYMBOL: &str = "?GetCachedFont@CFontAttr@@QAEPAUCS5RFontEntry@@I@Z";

pub const FILE_EVIDENCE: &str = "rugp.exe";
pub const RVMM_MODULE: &str = "rvmm.dll";
pub const VM60_MODULE: &str = "vm60.dll";
pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

const RUGP1_IMMEDIATE: [u8; 4] = [0x40, 0x81, 0x00, 0x00];
const RUGP2_SIG: &str = "0f b6 0e c1 e0 08 0b c1 b9 01 00 00 00 03 f1 89 45 08 89 75 0c";

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

fn get_cached_font_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "UnivUI::GetCachedFont",
        hook_type: HookType::CODEC_ANSI_BE,
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

static RUGP1_SLOT: AtomicU8 = AtomicU8::new(0);

const RUGP1_SLOT_NONE: u8 = 0;

const RUGP1_SCANNED_SLOTS: usize = 4;

const RUGP1_SPLIT_SLOT: usize = 2;

fn rugp1_resolved_config(slot: usize, allow_split: bool) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "rUGP",
        hook_type: HookType::CODEC_ANSI_BE | HookType::USING_CHAR,
        extraction: ExtractionSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot))),
            encoding: SourceEncoding::Ansi { codepage: 0 },
            read: TextReadOptions {
                mode: TextReadMode::SingleChar,
                invalid: InvalidEncodingPolicy::Reject,
            },
            indirect: Indirection::Direct,
            length_offset: None,
            padding: 0,
        },
        split: (slot == RUGP1_SPLIT_SLOT && allow_split).then_some(SplitSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            indirect: None,
        }),
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn rugp1_text_fun_impl(
    context: &HookContext,
    hp: &crate::params::HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
    allow_split: bool,
) {
    let latch = RUGP1_SLOT.load(Ordering::Acquire);
    if latch == RUGP1_SLOT_NONE {
        for index in 0..RUGP1_SCANNED_SLOTS {
            let Some(value) = (unsafe { context.read_stack_slot(index) }) else {
                break;
            };
            let is_ansi_char = value >> 16 == 0;
            if is_ansi_char {
                let bytes = (value as u16).to_le_bytes();
                buffer.assign_bytes(&bytes);
                *split = None;
                RUGP1_SLOT.store((index + 1) as u8, Ordering::Release);
                return;
            }
        }
        return;
    }

    let slot = (latch - 1) as usize;
    let resolved = rugp1_resolved_config(slot, allow_split);
    let Some(resolved_hp) = resolved.hook_param(hp.address) else {
        return;
    };
    if let Ok((resolved_buffer, resolved_split)) =
        extract_without_text_fun(&resolved, &resolved_hp, context, &ProcessMemoryReader)
    {
        *buffer = resolved_buffer;
        *split = resolved_split;
    }
}

fn rugp1_unique_text_fun(
    context: &HookContext,
    hp: &crate::params::HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    rugp1_text_fun_impl(context, hp, buffer, split, false);
}

fn rugp1_general_text_fun(
    context: &HookContext,
    hp: &crate::params::HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    rugp1_text_fun_impl(context, hp, buffer, split, true);
}

fn rugp1_config(unique_xref: bool) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "rUGP",
        hook_type: HookType::CODEC_ANSI_BE | HookType::USING_CHAR,
        extraction: ExtractionSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
            encoding: SourceEncoding::Ansi { codepage: 0 },
            read: TextReadOptions::null_terminated(2),
            indirect: Indirection::Direct,
            length_offset: None,
            padding: 0,
        },
        split: (!unique_xref).then_some(SplitSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            indirect: None,
        }),
        filter: None,
        text_fun: Some(if unique_xref {
            rugp1_unique_text_fun
        } else {
            rugp1_general_text_fun
        }),
        line_separator: &[],
    }
}

fn rugp1_fallback_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "rUGP",
        hook_type: HookType::CODEC_ANSI_BE,
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn rugp2_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "rUGP2",
        hook_type: HookType::NO_CONTEXT | HookType::CODEC_ANSI_BE,
        extraction: ExtractionSpec::new(
            ExtractionSource::Register(Register::Eax),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn rugp3_config(split: bool) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "rUGP3",
        hook_type: if split {
            HookType::NO_CONTEXT | HookType::CODEC_ANSI_BE
        } else {
            HookType::CODEC_ANSI_BE
        },
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: split.then_some(SplitSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            indirect: None,
        }),
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn module_ranges<'a>(input: &'a dyn ScanInput, name: &str) -> impl Iterator<Item = &'a ScanRange> {
    input
        .ranges()
        .iter()
        .filter(move |range| range.is_module(name))
}

fn module_base(input: &dyn ScanInput, name: &str) -> Option<usize> {
    module_ranges(input, name).map(|range| range.base).min()
}

fn find_rugp1(range: &ScanRange, search_start: usize) -> Option<HookCandidate> {
    let mut hits = range
        .bytes
        .windows(6)
        .enumerate()
        .filter_map(|(offset, bytes)| {
            let address = range.base.checked_add(offset)?;
            (address >= search_start && bytes[0] == 0x81 && bytes[2..] == RUGP1_IMMEDIATE)
                .then_some(offset)
        });
    let cmp_offset = hits.next()?;
    let cmp = range.base.checked_add(cmp_offset)?;
    let function = find_enclosing_aligned_function(range, cmp, 0x200)?;
    let end = range.base.checked_add(range.bytes.len())?;
    let refs = find_xref_reverse_checkcallop(range, function, range.base, end, 0xe8);
    if refs.len() == 1
        && let Some(address) = find_enclosing_aligned_function(range, refs[0], 0x100)
    {
        return Some(HookCandidate {
            address,
            config: rugp1_config(true),
        });
    }

    let function_offset = function.checked_sub(range.base)?;
    if range
        .bytes
        .get(function_offset..function_offset.checked_add(4)?)
        .is_some_and(|bytes| bytes[0] == 0x75 && bytes[2] == 0x8b && bytes[3] == 0x86)
    {
        return None;
    }
    Some(HookCandidate {
        address: function,
        config: rugp1_config(false),
    })
}

fn find_rugp1_fallback(
    range: &ScanRange,
    module_base: usize,
    search_stop: usize,
) -> Option<HookCandidate> {
    let pointer = u32::try_from(module_base.checked_add(0x20_000)?).ok()?;
    let pointer = pointer.to_le_bytes();
    let hit = range
        .bytes
        .windows(4)
        .enumerate()
        .find_map(|(offset, bytes)| {
            let address = range.base.checked_add(offset)?;
            (address < search_stop && bytes == pointer).then_some(offset)
        })?;
    for distance in 0..=0x200.min(hit) {
        let index = hit - distance;
        if index == 0 || index < 3 {
            continue;
        }
        if range.bytes.get(index) == Some(&0x90)
            && range.bytes.get(index - 3..index) == Some(&[0x90, 0x90, 0x90][..])
        {
            let address = range.base.checked_add(index + 1)?;
            return Some(HookCandidate {
                address,
                config: rugp1_fallback_config(),
            });
        }
    }
    None
}

fn find_rugp2(range: &ScanRange) -> Option<HookCandidate> {
    let pattern = BytePattern::parse(RUGP2_SIG).ok()?;
    let offset = pattern.find(&range.bytes)?;
    Some(HookCandidate {
        address: range.base.checked_add(offset + 8)?,
        config: rugp2_config(),
    })
}

fn find_iat_slot(input: &dyn ScanInput, module: &str, function: usize) -> Option<usize> {
    let bytes = u32::try_from(function).ok()?.to_le_bytes();

    module_ranges(input, module)
        .filter(|range| !range.executable)
        .find_map(|range| {
            let offset = range.bytes.windows(4).position(|window| window == bytes)?;
            range.base.checked_add(offset)
        })
}

fn find_rugp3(range: &ScanRange, glyph_iat_slot: usize) -> Option<HookCandidate> {
    let caller = find_iat_call_or_mov(range, glyph_iat_slot, None)?;
    let function = find_enclosing_aligned_function(range, caller, 0x200)?;
    let function_offset = function.checked_sub(range.base)?;
    let caller_offset = caller.checked_sub(range.base)?;
    let body = range.bytes.get(function_offset..caller_offset)?;
    if !body
        .windows(6)
        .any(|bytes| bytes[0] == 0x81 && bytes[2..] == RUGP1_IMMEDIATE)
    {
        return None;
    }
    let end = range.base.checked_add(range.bytes.len())?;
    let refs = find_xref_reverse_checkcallop(range, function, range.base, end, 0xe8);
    if refs.len() == 1
        && let Some(address) = find_enclosing_aligned_function(range, refs[0], 0x100)
    {
        return Some(HookCandidate {
            address,
            config: rugp3_config(false),
        });
    }
    Some(HookCandidate {
        address: function,
        config: rugp3_config(true),
    })
}

pub fn rugp_modules(input: &dyn ScanInput) -> Vec<HookCandidate> {
    if input.architecture() != Architecture::X86 {
        return Vec::new();
    }
    if let Some(rvmm_base) = module_base(input, RVMM_MODULE) {
        let normal_start = rvmm_base.saturating_add(0x20_000);

        for range in module_ranges(input, RVMM_MODULE).filter(|range| range.executable) {
            if let Some(candidate) = find_rugp1(range, normal_start) {
                return vec![candidate];
            }
        }

        for range in module_ranges(input, RVMM_MODULE).filter(|range| range.executable) {
            if let Some(candidate) = find_rugp1_fallback(range, rvmm_base, normal_start) {
                return vec![candidate];
            }
        }
    }
    for range in module_ranges(input, VM60_MODULE).filter(|range| range.executable) {
        if let Some(candidate) = find_rugp2(range) {
            return vec![candidate];
        }
    }
    Vec::new()
}

pub fn rugp_h3(input: &dyn ScanInput, glyph: Option<usize>) -> Vec<HookCandidate> {
    if input.architecture() != Architecture::X86 {
        return Vec::new();
    }
    if let Some(glyph) = glyph
        && let Some(glyph_iat_slot) = find_iat_slot(input, RVMM_MODULE, glyph)
    {
        for range in module_ranges(input, RVMM_MODULE).filter(|range| range.executable) {
            if let Some(candidate) = find_rugp3(range, glyph_iat_slot) {
                return vec![candidate];
            }
        }
    }
    Vec::new()
}

pub fn rugp_x86(get_cached_font: Option<usize>) -> Vec<HookCandidate> {
    match get_cached_font {
        Some(address) => vec![HookCandidate {
            address,
            config: get_cached_font_config(),
        }],
        None => Vec::new(),
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RugpAdapter;

impl RugpAdapter {
    pub const fn name(self) -> &'static str {
        "RUGP"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::File(FILE_EVIDENCE)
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
        get_cached_font: Option<usize>,
    ) -> DiscoveryResult {
        self.discover_full_with_glyph(input, get_cached_font, None)
    }

    pub fn discover_full_with_glyph(
        self,
        input: &dyn ScanInput,
        get_cached_font: Option<usize>,
        glyph: Option<usize>,
    ) -> DiscoveryResult {
        let mut candidates = rugp_modules(input);
        if candidates.is_empty() {
            candidates = rugp_x86(get_cached_font);
        }
        if candidates.is_empty() {
            candidates = rugp_h3(input, glyph);
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/rugp.rs"]
mod tests;
