use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

pub const MALIE_SIG1: &str = "c1 e3 05";
pub const MALIE_SIG2: &str = "83 c3";

pub const MALIE3_SIG: &str = "8b 44 24 04 8b 4c 24 08 50 51 e8 ?? ?? ?? ?? 83 c4 08";

pub const MALIE4_SIG: &str = "8b 54 24 04 8b 4c 24 08 52 51 e8 ?? ?? ?? ?? 83 c4 08";

const EMBED_MALIE_SIG: &str =
    "83 c4 08 85 ?? 74 12 8b ?? 8b ?? 8b ?? c1 e9 02 f3 a5 8b ?? 83 e1 03 f3 a4";

const EMBED_MALIE_MAX_FUNCTION_SIZE: usize = 0x800;

const MALIE_ALL_ASCII_DEFAULT_MAX: usize = 1500;

const MALIE_MAX_TEXT_UNITS: usize = crate::protocol::TEXT_BUFFER_SIZE / 2;

const MALIE_SCENARIO_ROLE: usize = 1;
const MALIE_NAME_ROLE: usize = 2;
const MALIE_OTHER_ROLE: usize = 3;

const MARKUP_ESCAPE: u16 = 0x7;
const MARKUP_RUBY: u16 = 0x1;
const MARKUP_SHORT_PAUSE: u16 = 0x4;
const MARKUP_PAUSE: u16 = 0x6;
const MARKUP_VOICE: u16 = 0x8;
const RUBY_READING_SEPARATOR: u16 = 0xa;
const IDEOGRAPHIC_SPACE: u16 = 0x3000;

fn malie_all_ascii(text: &[u16], maxsize: usize) -> bool {
    for &unit in text.iter().take(maxsize) {
        if unit == 0 {
            break;
        }
        if unit > 127 {
            return false;
        }
    }
    true
}

fn malie_rtrim(text: &[u16]) -> usize {
    let mut size = text.len();
    while size > 0 && (text[size - 1] <= 32 || text[size - 1] == IDEOGRAPHIC_SPACE) {
        size -= 1;
    }
    size
}

fn malie_parse_text_size(text: &[u16]) -> usize {
    let mut count = 0usize;
    let mut skip_null = false;
    let mut i = 0usize;
    loop {
        let cur = text.get(i).copied().unwrap_or(0);
        if cur == 0 && !skip_null {
            break;
        }
        if cur == 0 {
            skip_null = false;
        } else if cur == MARKUP_ESCAPE {
            match text.get(i + 1).copied() {
                Some(MARKUP_RUBY) => skip_null = true,
                Some(MARKUP_VOICE) => return count,
                Some(MARKUP_PAUSE) => return count + 2,
                _ => {}
            }
        }
        i += 1;
        count += 1;
    }
    count
}

fn malie_parse_text_data(text: &[u16]) -> Vec<u16> {
    if !text.contains(&MARKUP_ESCAPE) {
        let end = text
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(text.len());
        return text[..end].to_vec();
    }

    let mut ret = Vec::new();
    let mut i = 0usize;
    while let Some(&cur) = text.get(i) {
        if cur == 0 {
            break;
        }
        if cur == MARKUP_ESCAPE {
            match text.get(i + 1).copied() {
                Some(MARKUP_RUBY) => {
                    let start = i + 2;
                    let Some(rel) = text.get(start..).and_then(|rest| {
                        rest.iter().position(|&unit| unit == RUBY_READING_SEPARATOR)
                    }) else {
                        return Vec::new();
                    };
                    let p = start + rel;
                    ret.extend_from_slice(&text[start..p]);
                    let len = text
                        .get(p..)
                        .map(|rest| {
                            rest.iter()
                                .position(|&unit| unit == 0)
                                .unwrap_or(rest.len())
                        })
                        .unwrap_or(0);
                    i = p + len + 1;
                    continue;
                }
                Some(MARKUP_VOICE) => return ret,
                Some(MARKUP_PAUSE) => {
                    if let Some(pair) = text.get(i..i + 2) {
                        ret.extend_from_slice(pair);
                    }
                    return ret;
                }
                _ => {}
            }
        }
        ret.push(cur);
        i += 1;
    }
    ret
}

fn malie_filter_text_data(data: &mut Vec<u16>) {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        if data[i] == MARKUP_ESCAPE && data.get(i + 1) == Some(&MARKUP_SHORT_PAUSE) {
            i += 2;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    *data = out;
}

fn malie_replace_marker_with_zero(data: &mut Vec<u16>) {
    const ZERO_UNIT_MARKER: [u16; 3] = [0x5b, 0x30, 0x5d];
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        if data.get(i..i + 3) == Some(ZERO_UNIT_MARKER.as_slice()) {
            out.push(0);
            i += 3;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    *data = out;
}

struct MalieSegment {
    voice_prefix: Vec<u16>,
    old_data: Vec<u16>,
    trimmed_len: usize,
}

fn malie_segment_is_trivial(seg: &MalieSegment) -> bool {
    seg.trimmed_len == 0 || malie_all_ascii(&seg.old_data, seg.trimmed_len)
}

fn malie_for_each_segment(text: &[u16], mut on_segment: impl FnMut(MalieSegment)) -> bool {
    let mut pos = 0usize;
    while pos < text.len() && text[pos] != 0 {
        let mut cursor = pos;
        let mut voice_prefix = Vec::new();

        if text.get(cursor) == Some(&MARKUP_ESCAPE) && text.get(cursor + 1) == Some(&MARKUP_VOICE) {
            let Some(rest) = text.get(cursor..) else {
                return true;
            };
            let len = rest
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(rest.len());
            let end = (cursor + len + 1).min(text.len());
            voice_prefix = text[cursor..end].to_vec();
            cursor += len + 1;
        }

        let Some(slice) = text.get(cursor..) else {
            return true;
        };
        let size = malie_parse_text_size(slice);
        let mut old_data = malie_parse_text_data(slice);
        malie_filter_text_data(&mut old_data);
        if old_data.is_empty() {
            return false;
        }
        let trimmed_len = malie_rtrim(&old_data);

        on_segment(MalieSegment {
            voice_prefix,
            old_data,
            trimmed_len,
        });

        if size == 0 {
            break;
        }
        pos = cursor.saturating_add(size);
    }
    true
}

fn malie_detect_role(context: &HookContext) -> usize {
    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    let value = crate::engine::safe_read::u32(retaddr).unwrap_or(0);
    match value & 0xff0000ff {
        0x5700008b => MALIE_SCENARIO_ROLE,
        0x8300008b | 0x46000089 => MALIE_NAME_ROLE,
        _ => MALIE_OTHER_ROLE,
    }
}

pub fn malie_scenario_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let ptr = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    if ptr == 0 {
        return;
    }
    let text = crate::engine::safe_read::wide_raw(ptr, MALIE_MAX_TEXT_UNITS);
    if text.is_empty() || text[0] == 0 {
        return;
    }
    let starts_with_voice = text[0] == MARKUP_ESCAPE && text.get(1) == Some(&MARKUP_VOICE);
    if !starts_with_voice && malie_all_ascii(&text, MALIE_ALL_ASCII_DEFAULT_MAX) {
        return;
    }

    *split = Some(malie_detect_role(context));

    let mut collect: Vec<u16> = Vec::new();
    let completed = malie_for_each_segment(&text, |seg| {
        if !malie_segment_is_trivial(&seg) {
            collect.extend_from_slice(&seg.old_data[..seg.trimmed_len]);
        }
    });

    if completed {
        buffer.assign_utf16(&collect);
    }
}

pub(crate) fn malie_scenario_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let ptr = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    if ptr == 0 {
        return None;
    }
    let text = crate::engine::safe_read::wide_raw(ptr, MALIE_MAX_TEXT_UNITS);
    if text.is_empty() || text[0] == 0 {
        return None;
    }
    let starts_with_voice = text[0] == MARKUP_ESCAPE && text.get(1) == Some(&MARKUP_VOICE);
    if !starts_with_voice && malie_all_ascii(&text, MALIE_ALL_ASCII_DEFAULT_MAX) {
        return None;
    }

    let new_text = crate::engine::willplus_x86::translated_utf16(translated);

    let mut out: Vec<u16> = Vec::new();
    let mut update = false;
    let completed = malie_for_each_segment(&text, |seg| {
        out.extend_from_slice(&seg.voice_prefix);
        if malie_segment_is_trivial(&seg) {
            out.extend_from_slice(&seg.old_data);
            return;
        }
        let old_text = &seg.old_data[..seg.trimmed_len];
        if new_text.is_empty() || new_text == old_text {
            out.extend_from_slice(&seg.old_data);
            return;
        }
        update = true;
        out.extend_from_slice(&new_text);
        if seg.trimmed_len != seg.old_data.len() {
            out.extend_from_slice(&seg.old_data[seg.trimmed_len..]);
        }
    });

    if !completed || !update {
        return None;
    }

    malie_replace_marker_with_zero(&mut out);

    let mut bytes: Vec<u8> = Vec::with_capacity(out.len() * 2 + 6);
    for unit in &out {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    const UPSTREAM_ZERO_PADDING: [u8; 5] = [0; 5];
    const NUL_TERMINATOR: u8 = 0;
    bytes.extend_from_slice(&UPSTREAM_ZERO_PADDING);
    bytes.push(NUL_TERMINATOR);

    let slot_address = context.stack_slot_address(1)?;
    Some(EmbedWrite::memory(slot_address, bytes))
}

fn discover_embed_malie(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pat = BytePattern::must_parse(EMBED_MALIE_SIG);
    for range in input.ranges().iter().filter(|range| range.executable) {
        if let Some(off) = pat.find(&range.bytes) {
            let match_addr = range.base + off;
            if let Some(fn_addr) =
                find_enclosing_aligned_function(range, match_addr, EMBED_MALIE_MAX_FUNCTION_SIZE)
            {
                return Some(HookCandidate {
                    address: fn_addr,
                    config: HookConfig::embed_malie(),
                });
            }
        }
    }
    None
}

impl HookConfig {
    pub fn malie1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Malie",
            hook_type: HookType::CODEC_UTF16
                | HookType::USING_SPLIT
                | HookType::DATA_INDIRECT
                | HookType::SPLIT_INDIRECT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ebx),
                SourceEncoding::Utf16,
                Indirection::Indirect { index: -8 },
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Ebx),
                indirect: Some(0x10),
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn malie3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "malie3",
            hook_type: HookType::USING_STRING,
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

    pub fn malie4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "malie4",
            hook_type: HookType::USING_STRING,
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

    pub fn embed_malie() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedMalie",
            hook_type: HookType::CODEC_UTF16
                | HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(malie_scenario_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MalieAdapter;

impl MalieAdapter {
    pub const fn name(self) -> &'static str {
        "Malie"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("Malie.ini").matches_any(input)
                || FileEvidence::parse("Malie.exe").matches_any(input)
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let match_malie = FileEvidence::parse("Malie.ini").matches_any(input)
            || FileEvidence::parse("Malie.exe").matches_any(input);

        if match_malie {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();

        if let Some(candidate) = discover_embed_malie(input) {
            candidates.push(candidate);
        }

        let pat_malie1 = BytePattern::must_parse(MALIE_SIG1);
        let pat_malie2 = BytePattern::must_parse(MALIE_SIG2);
        let pat_malie3 = BytePattern::must_parse(MALIE3_SIG);
        let pat_malie4 = BytePattern::must_parse(MALIE4_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset1 in pat_malie1.scan(&range.bytes) {
                let start2 = offset1 + 3;
                if start2 < range.bytes.len() {
                    let sub_bytes = &range.bytes[start2..];
                    if let Some(offset2) = pat_malie2.find(sub_bytes) {
                        let hook_addr = range.base + start2 + offset2;
                        candidates.push(HookCandidate {
                            address: hook_addr,
                            config: HookConfig::malie1(),
                        });
                    }
                }
            }

            for offset in pat_malie3.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::malie3(),
                    });
                }
            }

            for offset in pat_malie4.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::malie4(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(MalieAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/malie.rs"]
mod tests;
