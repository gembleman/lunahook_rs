use crate::context::HookContext;
use crate::filters::FilterBuffer;
use crate::params::HookParam;
use std::ops::RangeInclusive;

pub const MAX_PROBE_SLOTS: usize = 64;

pub const DEFAULT_PROBE_SLOTS: usize = 16;

pub const MAX_PROBE_DEPTH: usize = 128;

const MAX_LINE_UNITS: usize = crate::protocol::TEXT_BUFFER_SIZE / 4;

pub const DEFAULT_PROBE_DEPTH: usize = 1;

const PROBE_SLOT_MASK: usize = 0xffff;
const PROBE_DEPTH_SHIFT: u32 = 16;

pub const fn pack_probe_options(slots: usize, depth: usize) -> usize {
    (slots & PROBE_SLOT_MASK) | (depth << PROBE_DEPTH_SHIFT)
}

const PREVIEW_UNITS: usize = 24;

fn is_text_unit(unit: u16) -> bool {
    const PRINTABLE_ASCII: RangeInclusive<u16> = 0x20..=0x7e;
    const DASHES_AND_QUOTES: RangeInclusive<u16> = 0x2010..=0x203b;
    const CJK_PUNCTUATION_AND_KANA: RangeInclusive<u16> = 0x3000..=0x30ff;
    const CJK_IDEOGRAPHS: RangeInclusive<u16> = 0x4e00..=0x9fff;
    const HANGUL: RangeInclusive<u16> = 0xac00..=0xd7a3;
    const WIDTH_FORMS: RangeInclusive<u16> = 0xff01..=0xff9f;
    [
        PRINTABLE_ASCII,
        DASHES_AND_QUOTES,
        CJK_PUNCTUATION_AND_KANA,
        CJK_IDEOGRAPHS,
        HANGUL,
        WIDTH_FORMS,
    ]
    .iter()
    .any(|range| range.contains(&unit))
}

fn wide_preview(address: usize) -> Option<String> {
    let units = crate::engine::safe_read::wide_string(address, PREVIEW_UNITS);
    if units.len() < 2 {
        return None;
    }
    if !units.iter().all(|&unit| is_text_unit(unit)) {
        return None;
    }
    let has_non_latin = units.iter().any(|&unit| unit > 0x2000);
    if !has_non_latin {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

fn slot_text(value: usize, depth: usize) -> String {
    let Some(pointed) = crate::engine::safe_read::u32(value) else {
        return format!("{value:x}");
    };
    let mut out = format!("{value:x}>{pointed:x}");
    const DWORD_BYTES: usize = 4;
    for step in 1..depth {
        let Some(field) = value
            .checked_add(step * DWORD_BYTES)
            .and_then(crate::engine::safe_read::u32)
        else {
            break;
        };
        out.push(',');
        out.push_str(&format!("{field:x}"));
    }
    let preview = wide_preview(value)
        .or_else(|| crate::engine::safe_read::usize(value).and_then(wide_preview));
    if let Some(text) = preview {
        out.push('~');
        out.push_str(&text);
    }
    out
}

#[cfg(target_arch = "x86")]
fn register_text(context: &HookContext, depth: usize) -> String {
    format!(
        "eax={} ecx={} edx={} ebx={} esi={} edi={} ebp={}",
        slot_text(context.eax, depth),
        slot_text(context.ecx, depth),
        slot_text(context.edx, depth),
        slot_text(context.ebx, depth),
        slot_text(context.esi, depth),
        slot_text(context.edi, depth),
        slot_text(context.ebp, depth),
    )
}

#[cfg(target_arch = "x86_64")]
fn register_text(context: &HookContext, depth: usize) -> String {
    format!(
        "rax={} rcx={} rdx={} rbx={} rsi={} rdi={} rbp={} r8={} r9={}",
        slot_text(context.rax, depth),
        slot_text(context.rcx, depth),
        slot_text(context.rdx, depth),
        slot_text(context.rbx, depth),
        slot_text(context.rsi, depth),
        slot_text(context.rdi, depth),
        slot_text(context.rbp, depth),
        slot_text(context.r8, depth),
        slot_text(context.r9, depth),
    )
}

pub fn probe_text_fun(
    context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let slots = probe_slots(hp.user_value);
    let depth = probe_depth(hp.user_value);
    let mut line = register_text(context, depth);
    for index in 0..slots {
        if line.len() >= MAX_LINE_UNITS {
            break;
        }
        let Some(value) = (unsafe { context.read_stack_slot(index) }) else {
            break;
        };
        line.push_str(&format!(" s{index}={}", slot_text(value, depth)));
    }
    let units: Vec<u16> = line.encode_utf16().collect();
    buffer.assign_utf16(&units);
}

pub fn probe_slots(packed: usize) -> usize {
    let requested = packed & PROBE_SLOT_MASK;
    if requested == 0 {
        DEFAULT_PROBE_SLOTS
    } else {
        requested.min(MAX_PROBE_SLOTS)
    }
}

pub fn probe_depth(packed: usize) -> usize {
    let requested = packed >> PROBE_DEPTH_SHIFT;
    if requested == 0 {
        DEFAULT_PROBE_DEPTH
    } else {
        requested.min(MAX_PROBE_DEPTH)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/probe.rs"]
mod tests;
