use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    find_enclosing_aligned_function, find_lea_addr_all_in_range, reverse_find_in_range,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, is_valid_utf8};
use crate::params::{HookParam, HookType};
use crate::stringutils::{end_with_bytes, re_sub_bytes, start_with_bytes};
use std::sync::Mutex;

pub const FRE_MODULE: &str = "Adobe AIR.dll";
pub const FRE_SYMBOL: &str = "FREGetObjectAsUTF8";
const MODULE_SCAN_RANGE: usize = 0x600000;

const INSERT_AIR_SIG: &str = "0f b7 0a 8b d8 4f 66 3b cb 73 05 ff 45 fc eb 3a";
const AIR_HOOK2_SIG: &str = "66 83 f8 19 77 ?? 81 c7 e0 ff 00 00";
const AIR_HOOK2_BACK: &str = "c2 10 00";
const AIR3_SIG: &str = concat!(
    "8b 85 ?? ?? ?? ?? 8b 4e 04 85 c9 0f 85 ?? ?? ?? ?? ff 70 14 8b 78 0c 8b cf ",
    "68 b8 00 00 00 ff 15 ?? ?? ?? ?? ff d7 8b c8 83 c4 08 85 c9 0f 85 ?? ?? ?? ??"
);
const TEXT_LITERAL: &[u8] = b".rend.text.set\0";

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

const H4_SIG: &str = concat!(
    "8a 01 8a d0 3a 06 75 ?? 84 d2 74 ?? 8a 41 01 8a d0 3a 46 01 75 ?? ",
    "83 c1 02 83 c6 02 84 d2 75 ??"
);
const H4_BACK: usize = 0x80;

fn adobe_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input
        .ranges()
        .iter()
        .filter(|range| range.is_module(FRE_MODULE))
}

fn adobe_base(input: &dyn ScanInput) -> Option<usize> {
    adobe_ranges(input).map(|range| range.base).min()
}

fn merged_adobe_ranges(input: &dyn ScanInput, executable: Option<bool>) -> Vec<ScanRange> {
    let mut ranges: Vec<_> = adobe_ranges(input)
        .filter(|range| executable.is_none_or(|value| range.executable == value))
        .cloned()
        .collect();
    ranges.sort_by_key(|range| range.base);
    let mut merged: Vec<ScanRange> = Vec::new();
    for range in ranges {
        if let Some(previous) = merged.last_mut()
            && previous.is_module(FRE_MODULE)
            && range.is_module(FRE_MODULE)
            && (executable.is_none() || previous.executable == range.executable)
            && previous.base.checked_add(previous.bytes.len()) == Some(range.base)
        {
            std::sync::Arc::make_mut(&mut previous.bytes).extend_from_slice(&range.bytes);
            if executable.is_none() {
                previous.executable &= range.executable;
            }
        } else {
            merged.push(range);
        }
    }
    merged
}

fn within_module(range: &ScanRange, start: usize, end: usize) -> Option<&[u8]> {
    let range_end = range.base.checked_add(range.bytes.len())?;
    let start = start.max(range.base);
    let end = end.min(range_end);
    if start >= end {
        return None;
    }
    let start_offset = start.checked_sub(range.base)?;
    let end_offset = end.checked_sub(range.base)?;
    range.bytes.get(start_offset..end_offset)
}

fn module_code_match(input: &dyn ScanInput, pattern: &BytePattern) -> Option<usize> {
    let base = adobe_base(input)?;
    let end = base.checked_add(MODULE_SCAN_RANGE)?;
    for range in merged_adobe_ranges(input, Some(true)) {
        let start = range.base.max(base);
        let Some(bytes) = within_module(&range, start, end) else {
            continue;
        };
        let Some(offset) = pattern.find(bytes) else {
            continue;
        };
        return start.checked_add(offset);
    }
    None
}

fn airnovel_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "AIRNovel",
        hook_type: HookType::CODEC_UTF16
            .union(HookType::USING_STRING)
            .union(HookType::DATA_INDIRECT),
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            SourceEncoding::Utf16,
            Indirection::Indirect { index: 8 },
        ),

        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn insert_adobe_air_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "Adobe AIR",
        hook_type: HookType::CODEC_UTF16,
        extraction: ExtractionSpec::new(
            ExtractionSource::Register(Register::Edx),
            SourceEncoding::Utf16,
            Indirection::Indirect { index: 0 },
        ),
        split: Some(SplitSpec {
            source: ExtractionSource::BaseOffset(0xd8),
            indirect: None,
        }),
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn adobe_air_hook2_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "AdobeAIR",
        hook_type: HookType::CODEC_UTF16.union(HookType::USING_STRING),
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            SourceEncoding::Utf16,
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

static AIR3_LENGTH: Mutex<usize> = Mutex::new(0);
static AIR3_LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn air3_length_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let length = String::from_utf8_lossy(buffer.as_bytes())
        .encode_utf16()
        .count();
    let mut previous = AIR3_LENGTH.lock().expect("AIR3 length lock poisoned");
    if length <= *previous {
        *previous = length;
        buffer.clear();
    } else {
        *previous = length;
    }
}

fn air3_utf8_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if !is_valid_utf8(buffer.as_bytes()) {
        buffer.clear();
        return;
    }
    let mut last = AIR3_LAST.lock().expect("AIR3 last lock poisoned");
    if *last == buffer.as_bytes() {
        buffer.clear();
        return;
    }
    *last = buffer.as_bytes().to_vec();
}

fn air3_config(full_string: bool) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "AIRNovel3",
        hook_type: HookType::CODEC_UTF8
            .union(HookType::USING_STRING)
            .union(HookType::NO_CONTEXT)
            .union(if full_string {
                HookType::FULL_STRING
            } else {
                HookType::empty()
            }),
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            SourceEncoding::Utf8,
            Indirection::Direct,
        ),
        split: None,
        filter: Some(if full_string {
            air3_utf8_filter
        } else {
            air3_length_filter
        }),
        text_fun: None,
        line_separator: &[],
    }
}

fn air_text_text_fun(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(gate) = (unsafe { context.read_stack_slot(2) }) else {
        return;
    };
    if gate == 0 {
        return;
    }
    let Some(pointer) = (unsafe { context.read_stack_slot(1) }) else {
        return;
    };
    if pointer == 0 {
        return;
    }
    let bytes = crate::engine::safe_read::c_string(pointer, crate::protocol::TEXT_BUFFER_SIZE);
    buffer.assign_bytes(&bytes);
}

static AIR_TEXT_INDEX: Mutex<usize> = Mutex::new(0);

fn air_text_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let mut index = AIR_TEXT_INDEX.lock().expect("AIR text index lock poisoned");
    let drop = *index % 2 == 1;
    *index = index.wrapping_add(1);
    if drop {
        buffer.clear();
        return;
    }
    let bytes = re_sub_bytes(buffer.as_bytes(), "<font color='.*?>", "");
    let bytes = re_sub_bytes(&bytes, "</font>", "");
    buffer.assign_bytes(&bytes);
}

fn air_text_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "AIRNovel4",
        hook_type: HookType::CODEC_UTF8
            .union(HookType::USING_STRING)
            .union(HookType::FULL_STRING),
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            SourceEncoding::Utf8,
            Indirection::Direct,
        ),
        split: None,
        filter: Some(air_text_filter),
        text_fun: Some(air_text_text_fun),
        line_separator: &[],
    }
}

fn insert_adobe_air_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(INSERT_AIR_SIG);
    module_code_match(input, &pattern)
        .and_then(|address| address.checked_add(3))
        .map(|address| HookCandidate {
            address,
            config: insert_adobe_air_config(),
        })
        .into_iter()
        .collect()
}

fn adobe_air_hook2_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(AIR_HOOK2_SIG);
    let back = BytePattern::must_parse(AIR_HOOK2_BACK);
    let Some(address) = module_code_match(input, &pattern) else {
        return Vec::new();
    };
    merged_adobe_ranges(input, Some(true))
        .into_iter()
        .find_map(|range| {
            let start = address.saturating_sub(0x1000);
            let found = reverse_find_in_range(&back, &range, address, 0x1000)?;
            (found >= start).then_some(HookCandidate {
                address: found.checked_add(3)?,
                config: adobe_air_hook2_config(),
            })
        })
        .into_iter()
        .collect()
}

fn adobelair3_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(AIR3_SIG);
    let Some(address) = module_code_match(input, &pattern) else {
        return Vec::new();
    };
    vec![
        HookCandidate {
            address,
            config: air3_config(false),
        },
        HookCandidate {
            address: address.saturating_add(6),
            config: air3_config(true),
        },
    ]
}

fn text_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let Some(base) = adobe_base(input) else {
        return Vec::new();
    };
    let end = base.saturating_add(MODULE_SCAN_RANGE);
    let mut literals = Vec::new();
    for range in merged_adobe_ranges(input, None) {
        let start = range.base.max(base);
        let Some(bytes) = within_module(&range, start, end) else {
            continue;
        };
        for offset in bytes
            .windows(TEXT_LITERAL.len())
            .enumerate()
            .filter_map(|(offset, bytes)| (bytes == TEXT_LITERAL).then_some(offset))
        {
            if let Some(address) = start.checked_add(offset) {
                literals.push(address);
            }
        }
    }
    let lea_pattern = BytePattern::must_parse("55 81 ec");
    for literal in literals {
        for range in merged_adobe_ranges(input, None) {
            let start = range.base.max(base);
            let leas = find_lea_addr_all_in_range(&range, literal, start, end);
            for lea in leas {
                if let Some(address) = reverse_find_in_range(&lea_pattern, &range, lea, 0x80) {
                    return vec![HookCandidate {
                        address,
                        config: air_text_config(),
                    }];
                }
            }
        }
    }
    Vec::new()
}

fn adobe_module_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let mut candidates = Vec::new();
    candidates.extend(insert_adobe_air_candidates(input));
    candidates.extend(adobe_air_hook2_candidates(input));
    candidates.extend(adobelair3_candidates(input));
    candidates.extend(text_candidates(input));
    candidates
}

static H4_LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn adobe4_text_fun(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    fn stack_dword(context: &crate::context::HookContext, slot: usize) -> usize {
        let base = context.stack as usize;
        crate::engine::safe_read::u32(base.wrapping_add(slot.wrapping_mul(4))).unwrap_or(0) as usize
    }
    if stack_dword(context, 2) == 1 {
        let ptr = stack_dword(context, 1);
        let bytes = crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE);
        buffer.assign_bytes(&bytes);
    }
}

fn adobe4_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes().to_vec();
    if start_with_bytes(&s, b"<") && end_with_bytes(&s, b">") {
        buffer.clear();
        return;
    }
    let mut last = H4_LAST.lock().expect("H4_LAST mutex");
    if *last == s {
        buffer.clear();
        return;
    }
    let previous = last.clone();
    *last = s.clone();
    drop(last);
    if start_with_bytes(&s, &previous) {
        buffer.assign_bytes(&s[previous.len()..]);
    } else if String::from_utf8_lossy(&s).encode_utf16().count() > 2 {
        let mut wrapped = b"\xe3\x80\x90".to_vec();
        wrapped.extend_from_slice(&s);
        wrapped.extend_from_slice(b"\xe3\x80\x91");
        buffer.assign_bytes(&wrapped);
    }
}

fn adobe4_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "Adobe4",
        hook_type: HookType::CODEC_UTF8.union(HookType::USING_STRING),
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            SourceEncoding::Utf8,
            Indirection::Direct,
        ),
        split: None,
        filter: Some(adobe4_filter),
        text_fun: Some(adobe4_text_fun),
        line_separator: &[],
    }
}

fn h4_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(H4_SIG);
    for range in input
        .ranges()
        .iter()
        .filter(|range| range.module().is_none())
    {
        let Some(match_offset) = pattern.find(&range.bytes) else {
            continue;
        };
        let Some(addr) = range.base.checked_add(match_offset) else {
            continue;
        };
        let Some(func) = find_enclosing_aligned_function(range, addr, H4_BACK) else {
            continue;
        };
        return vec![HookCandidate {
            address: func,
            config: adobe4_config(),
        }];
    }
    Vec::new()
}

pub fn adobe_air_x86(
    input: &dyn ScanInput,
    fre_get_object_as_utf8: Option<usize>,
) -> Vec<HookCandidate> {
    if input.architecture() != Architecture::X86 {
        return Vec::new();
    }
    let module_candidates = adobe_module_candidates(input);
    if !module_candidates.is_empty() {
        return module_candidates;
    }
    if let Some(fre) = fre_get_object_as_utf8 {
        for range in input.ranges() {
            if let Some(rel) = i32_at(range, fre + 0x5b) {
                let func = (fre as u32)
                    .wrapping_add(0x5a)
                    .wrapping_add(5)
                    .wrapping_add(rel as u32) as usize;
                return vec![HookCandidate {
                    address: func,
                    config: airnovel_config(),
                }];
            }
        }

        return Vec::new();
    }
    h4_candidates(input)
}

fn i32_at(range: &ScanRange, address: usize) -> Option<i32> {
    let offset = address.checked_sub(range.base)?;
    let bytes: [u8; 4] = range.bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdobeAirAdapter;

impl AdobeAirAdapter {
    pub const fn name(self) -> &'static str {
        "AdobeAir"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(&[
            "Adobe AIR\\Versions\\1.0\\Adobe AIR.dll",
            "*.swf",
            "bg/*.swf",
        ])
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
        fre_get_object_as_utf8: Option<usize>,
    ) -> DiscoveryResult {
        let candidates = adobe_air_x86(input, fre_get_object_as_utf8);
        DiscoveryResult::from_candidates(candidates)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/adobe_air.rs"]
mod tests;
