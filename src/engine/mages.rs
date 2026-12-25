use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::reverse_find_in_range_aligned;
use super::{Architecture, ScanInput, ScanRange};
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

#[cfg(test)]
pub(crate) static GLOBALS_LOCK: Mutex<()> = Mutex::new(());

mod mages_data {
    pub const CHARSET_DEFAULT: &str = include_str!("mages_data/charset_default.txt");
    pub const CHARSET_RNE: &str = include_str!("mages_data/charset_Robotics_Notes_Elite.txt");
    pub const CHARSET_RND: &str = include_str!("mages_data/charset_Robotics_Notes_Dash.txt");
    pub const CHARSET_FTC: &str = include_str!("mages_data/charset_Famicom_Tantei_Club.txt");
    pub const CHARSET_SINCE: &str = include_str!("mages_data/charset_SINce_Memories.txt");
    pub const CHARSET_SGMDE: &str = include_str!("mages_data/charset_SG_My_Darlings_Embrace.txt");
    pub const CHARSET_SGLBP: &str =
        include_str!("mages_data/charset_SG_Linear_Bounded_Phenogram.txt");
    pub const CHARSET_SGHD: &str = include_str!("mages_data/charset_SGHD.txt");
    pub const CHARSET_IWAKURA: &str = include_str!("mages_data/charset_IwakuraAria.txt");
    pub const CHARSET_9: &str = include_str!("mages_data/charset_9.txt");

    pub const COMPOUND_DEFAULT: &str = include_str!("mages_data/compound_chars_default.txt");
    pub const COMPOUND_RNE: &str =
        include_str!("mages_data/compound_chars_Robotics_Notes_Elite.txt");
    pub const COMPOUND_RND: &str =
        include_str!("mages_data/compound_chars_Robotics_Notes_Dash.txt");
    pub const COMPOUND_SGHD: &str = include_str!("mages_data/compound_chars_SGHD.txt");
}

const COMPOUND_CHARS: [Option<&str>; 10] = [
    Some(mages_data::COMPOUND_DEFAULT),
    Some(mages_data::COMPOUND_RNE),
    Some(mages_data::COMPOUND_RND),
    None,
    None,
    None,
    Some(mages_data::COMPOUND_SGHD),
    None,
    None,
    None,
];

const CHARSETS: [&str; 10] = [
    mages_data::CHARSET_DEFAULT,
    mages_data::CHARSET_RNE,
    mages_data::CHARSET_RND,
    mages_data::CHARSET_FTC,
    mages_data::CHARSET_SINCE,
    mages_data::CHARSET_SGMDE,
    mages_data::CHARSET_SGLBP,
    mages_data::CHARSET_SGHD,
    mages_data::CHARSET_IWAKURA,
    mages_data::CHARSET_9,
];

pub type MagesTable = HashMap<u32, Vec<u16>>;

static TABLES: OnceLock<Vec<MagesTable>> = OnceLock::new();

fn table(idx: usize) -> &'static MagesTable {
    let tables = TABLES.get_or_init(|| (0..10).map(create_table).collect());
    &tables[idx]
}

pub fn create_table(idx: usize) -> MagesTable {
    let mut t = MagesTable::new();
    if let Some(compound) = COMPOUND_CHARS[idx] {
        parse_compound_into(&mut t, compound);
    }
    parse_charset_into(&mut t, idx, CHARSETS[idx]);
    t
}

fn parse_compound_into(table: &mut MagesTable, text: &str) {
    for line in text.split('\n') {
        let pair: Vec<&str> = line.split('=').collect();
        if pair.len() != 2 {
            continue;
        }

        let key_all = pair[0];
        if key_all.len() < 2
            || !key_all.is_char_boundary(1)
            || !key_all.is_char_boundary(key_all.len() - 1)
        {
            continue;
        }
        let key = &key_all[1..key_all.len() - 1];
        let mut keys = key.split('-');
        let lo = keys.next().unwrap_or("");
        let hi = keys.next().unwrap_or(lo);

        let (Ok(start), Ok(end)) = (u32::from_str_radix(lo, 16), u32::from_str_radix(hi, 16))
        else {
            continue;
        };
        let value: Vec<u16> = pair[1].encode_utf16().collect();
        if start > end {
            continue;
        }
        let mut i = start;
        loop {
            let char_code = ((i & 0xFF) << 8) | (i >> 8);
            table.insert(char_code, value.clone());
            if i == end {
                break;
            }
            match i.checked_add(1) {
                Some(next) => i = next,
                None => break,
            }
        }
    }
}

fn parse_charset_into(table: &mut MagesTable, idx: usize, text: &str) {
    for (i, ch) in text.chars().filter(|&c| c != '\n' && c != '\r').enumerate() {
        let i = i as u32;
        let char_code = if idx == 9 {
            let b = i.to_le_bytes();
            (b[3] as u32)
                .wrapping_add((b[2] as u32) << 8)
                .wrapping_add((b[1] as u32) << 16)
                .wrapping_add(0x80)
                .wrapping_add((b[0] as u32) << 24)
        } else {
            let c = 0x8000u32.wrapping_add(i);
            ((c & 0xFF) << 8) | (c >> 8)
        };

        table.insert(char_code, vec![ch as u32 as u16]);
    }
}

fn decode_at<R>(
    table: &MagesTable,
    idx9: bool,
    cursor: &mut usize,
    read: &mut R,
    out: &mut Vec<u16>,
) -> bool
where
    R: FnMut(usize) -> Option<u8>,
{
    let code = if idx9 {
        let mut bytes = [0u8; 4];
        for (k, slot) in bytes.iter_mut().enumerate() {
            match read(*cursor + k) {
                Some(v) => *slot = v,
                None => return false,
            }
        }
        *cursor += 4;
        u32::from_le_bytes(bytes)
    } else {
        let (Some(lo), Some(hi)) = (read(*cursor), read(*cursor + 1)) else {
            return false;
        };
        *cursor += 2;
        u16::from_le_bytes([lo, hi]) as u32
    };
    match table.get(&code) {
        Some(value) => out.extend_from_slice(value),

        None => out.extend(format!("[{code:x}]").encode_utf16()),
    }
    true
}

pub fn decode_sc3_table<R>(mut read: R, table: &MagesTable, idx9: bool) -> Vec<u16>
where
    R: FnMut(usize) -> Option<u8>,
{
    let mut s: Vec<u16> = Vec::new();
    let mut bottom: Vec<u16> = Vec::new();
    let mut rubi: Vec<u16> = Vec::new();
    let mut edx: usize = 0;
    'outer: while let Some(c) = read(edx) {
        if c == 0xFF {
            break;
        }
        if c >= 0xB0 {
            edx += 1;
            continue;
        }
        if c >= 0x80 {
            if !decode_at(table, idx9, &mut edx, &mut read, &mut s) {
                break;
            }
            continue;
        }

        edx += 1;
        match c {
            0 => s.push(0x20),
            1 => {
                bottom.clear();
                loop {
                    let Some(c2) = read(edx) else { break 'outer };
                    if c2 == 2 {
                        edx += 1;
                        break;
                    } else if c2 < 0x20 {
                        edx += 1;
                    } else if !decode_at(table, idx9, &mut edx, &mut read, &mut bottom) {
                        break 'outer;
                    }
                }
                if !bottom.is_empty() {
                    s.extend("【".encode_utf16());
                    s.extend_from_slice(&bottom);
                    s.extend("】".encode_utf16());
                }
            }
            2 => {}
            4 | 0x15 => {
                let Some(mut token) = read(edx) else { break };
                if token == 0 {
                    edx += 1;
                } else {
                    loop {
                        if token & 0x80 != 0 {
                            edx = match token & 0x60 {
                                0x00 => edx + 2,
                                0x20 => edx + 3,
                                0x40 => edx + 4,
                                _ => edx + 5,
                            };
                        } else {
                            edx += 2;
                        }
                        let Some(t) = read(edx) else { break };
                        token = t;
                        if token == 0 {
                            break;
                        }
                    }
                }
            }
            0x0C | 0x11 | 0x12 | 0x13 => {
                edx += 2;
            }
            9 => {
                rubi.clear();
                bottom.clear();
                loop {
                    let Some(c2) = read(edx) else { break 'outer };
                    if c2 == 0x0A {
                        edx += 1;
                        loop {
                            let Some(c3) = read(edx) else { break 'outer };
                            if c3 == 0x0B {
                                break;
                            } else if c3 < 0x20 {
                                edx += 1;
                            } else if !decode_at(table, idx9, &mut edx, &mut read, &mut rubi) {
                                break 'outer;
                            }
                        }
                    } else if c2 == 0x0B {
                        edx += 1;
                        break;
                    } else if c2 < 0x20 {
                        edx += 1;
                    } else {
                        let start = s.len();
                        if !decode_at(table, idx9, &mut edx, &mut read, &mut s) {
                            break 'outer;
                        }
                        bottom.extend_from_slice(&s[start..]);
                    }
                }
                let _ = rubi;
            }
            _ => {}
        }
    }
    s
}

pub fn decode_sc3_with<R>(read: R, idx: usize) -> Vec<u16>
where
    R: FnMut(usize) -> Option<u8>,
{
    decode_sc3_table(read, table(idx), idx == 9)
}

pub fn decode_sc3(data: &[u8], idx: usize) -> Vec<u16> {
    decode_sc3_with(|i| data.get(i).copied(), idx)
}

const LIVE_WINDOW: usize = 0x1000;

fn decode_sc3_live(ptr: usize, idx: usize) -> Vec<u16> {
    decode_sc3_with(
        |offset| {
            if offset >= LIVE_WINDOW {
                return None;
            }
            crate::engine::safe_read::u8(ptr.wrapping_add(offset))
        },
        idx,
    )
}

pub static X86_REG_KIND: AtomicUsize = AtomicUsize::new(0);

pub static GAMETYPE: AtomicUsize = AtomicUsize::new(0);

static LAST_FILTERED: Mutex<Vec<u16>> = Mutex::new(Vec::new());

const KIND_EBX: usize = 0;
const KIND_ECX: usize = 1;
const KIND_EDX: usize = 2;
const KIND_ESI: usize = 3;
const KIND_EDI: usize = 4;

fn context_reg_x86(context: &crate::context::HookContext, kind: usize) -> usize {
    #[cfg(target_arch = "x86")]
    {
        match kind {
            KIND_ECX => context.ecx,
            KIND_EDX => context.edx,
            KIND_ESI => context.esi,
            KIND_EDI => context.edi,
            _ => context.ebx,
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let full = match kind {
            KIND_ECX => context.rcx,
            KIND_EDX => context.rdx,
            KIND_ESI => context.rsi,
            KIND_EDI => context.rdi,
            _ => context.rbx,
        };
        (full as u32) as usize
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = (context, kind);
        0
    }
}

fn current_string_x86(context: &crate::context::HookContext) -> Vec<u16> {
    let ptr = context_reg_x86(context, X86_REG_KIND.load(Ordering::Relaxed));
    decode_sc3_live(ptr, GAMETYPE.load(Ordering::Relaxed))
}

pub fn mages_x86_text_unfiltered(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let s = current_string_x86(context);
    buffer.assign_utf16(&s);
}

pub fn mages_x86_text_filtered(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let s = current_string_x86(context);
    let mut last = LAST_FILTERED.lock().expect("LAST_FILTERED mutex");
    if *last == s {
        return;
    }
    *last = s.clone();
    drop(last);
    buffer.assign_utf16(&s);
}

pub fn mages_x64_rbx_text(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    {
        let ptr = context.rbx;
        let s = decode_sc3_live(ptr, GAMETYPE.load(Ordering::Relaxed));
        buffer.assign_utf16(&s);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, buffer);
    }
}

pub fn mages_x64_rcx_text(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    {
        let Some(ptr) = crate::engine::safe_read::usize(context.rcx) else {
            return;
        };
        let s = decode_sc3_live(ptr, GAMETYPE.load(Ordering::Relaxed));
        buffer.assign_utf16(&s);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, buffer);
    }
}

fn mages_config(
    architecture: Architecture,
    name: &'static str,
    source: Register,
    no_context: bool,
    text_fun: fn(&crate::context::HookContext, &HookParam, &mut FilterBuffer, &mut Option<usize>),
) -> HookConfig {
    let mut hook_type = HookType::USING_STRING.union(HookType::CODEC_UTF16);
    if no_context {
        hook_type = hook_type.union(HookType::NO_CONTEXT);
    }
    HookConfig {
        architecture,
        name,
        hook_type,
        extraction: ExtractionSpec::new(
            ExtractionSource::Register(source),
            SourceEncoding::Utf16,
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: Some(text_fun),
        line_separator: &[],
    }
}

fn mages_text_unfiltered_config() -> HookConfig {
    mages_config(
        Architecture::X86,
        "MAGES_text",
        Register::Edx,
        true,
        mages_x86_text_unfiltered,
    )
}

fn mages_text_filtered_config() -> HookConfig {
    mages_config(
        Architecture::X86,
        "MAGES_text",
        Register::Edx,
        true,
        mages_x86_text_filtered,
    )
}

fn mages_mail_config() -> HookConfig {
    mages_config(
        Architecture::X86,
        "MAGES_mail",
        Register::Edx,
        true,
        mages_x86_text_unfiltered,
    )
}

fn mages_x64_rbx_config() -> HookConfig {
    mages_config(
        Architecture::X64,
        "MAGES",
        Register::Rbx,
        true,
        mages_x64_rbx_text,
    )
}

fn mages_x64_rcx_config() -> HookConfig {
    mages_config(
        Architecture::X64,
        "MAGES",
        Register::Rcx,
        false,
        mages_x64_rcx_text,
    )
}

pub const X86_DIALOG_SIG1: &str =
    "85 ?? 74 ?? 83 ?? 01 74 ?? 83 ?? 04 74 ?? c7 05 ?? ?? ?? ?? 01 00 00 00";
pub const X86_DIALOG_SIG1_OFFSET: usize = 2;
const X86_DIALOG_SIG2: &str = "57 85 ?? 74 ?? 83 ?? 01 74 ?? 83 ?? 04";
const X86_DIALOG_SIG2_OFFSET: usize = 3;

const X64_DIALOG_SIG: &str = "85 ?? 74 ?? 41 83 ?? 01 74 ?? 41 83 ?? 04 74 ?? 41";
const X64_DIALOG_SIG_OFFSET: usize = 2;

const FF2_SIGS: [(&str, usize); 6] = [
    (
        "b8 f1 19 76 05 f7 ?? c1 ea 0a ?? 89 94 82 ?? ?? ?? ?? b8 d3 4d 62 10 41 f7 ?? c1 ?? 06",
        0x200,
    ),
    (
        "b9 80 bb 00 00 f7 ?? 8b 0d ?? ?? ?? ?? 8d 0c 8d 02 00 00 00 8b c9 48 8d 15 ?? ?? ?? ?? 89 04 8a 33 d2 8b 44 24 ?? b9 e8 03 00 00 f7 ??",
        0x250,
    ),
    (
        "b8 f1 19 76 05 f7 ?? c1 ea 0a 41 8d 40 02 ?? 89 94 82 ?? ?? ?? ?? b8 d3 4d 62 10 41 f7 ?? c1 ?? 06",
        0x200,
    ),
    (
        "0f b6 ?? 83 e0 60 74 ?? 83 f8 20 74 ?? 83 f8 40 74 ?? 83 f8 60 75 ?? 48 83 c3 06",
        0x450,
    ),
    ("41 83 e1 7f 41 c1 e1 08 0f b6 43 01 44 03 c8", 0xa00),
    ("44 0f b6 5b 01 41 c1 e3 08 0f b6 43 02 44 03 d8", 0xa00),
];

const FF2_START: &str = "?? 89 ?? 24 ?? ?? 89 ?? 24 18";

const MAIL_SIG1: &str = "e8 ?? ?? ?? 00 6a 18 50 68 ?? 01 00 00 e8 ?? ?? ?? ?? 8b";
const MAIL_SIG1_SIZE: usize = 19;
const MAIL_SIG2: &str = "e8 ?? ?? ?? 00 6a 18 ?? ?? b9 ?? 01 00 00 e8 ?? ?? ?? ?? 8b";
const MAIL_SIG2_SIZE: usize = 20;

fn byte_at(range: &ScanRange, address: usize) -> Option<u8> {
    range.bytes.get(address.checked_sub(range.base)?).copied()
}

fn dword_at(range: &ScanRange, address: usize) -> Option<u32> {
    let base = address.checked_sub(range.base)?;
    let bytes: [u8; 4] = range.bytes.get(base..base + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn i32_at(range: &ScanRange, address: usize) -> Option<i32> {
    dword_at(range, address).map(|v| v as i32)
}

fn gametype_for_x86(offset: usize) -> usize {
    match offset {
        0x6e69b | 0x6e77b => 5,
        0x4ef60 => 6,
        0x498b0 => 7,
        0x9f723 => 1,
        0xf70a6 => 2,
        _ => 0,
    }
}

fn dialog_pos(
    range: &ScanRange,
    pattern: &crate::discovery::BytePattern,
    sig_offset: usize,
) -> Option<usize> {
    let offset = pattern.find(&range.bytes)?;
    let mut pos = range.base + offset + sig_offset;
    let jzoff = byte_at(range, pos + 1)?;
    pos = pos.wrapping_add(jzoff as usize).wrapping_add(2);
    Some(pos)
}

fn find_source_register_x86(range: &ScanRange, mut pos: usize) -> Option<(usize, usize)> {
    for _ in 0..0x200 {
        if byte_at(range, pos) == Some(0x8A) {
            let kind = match byte_at(range, pos + 1) {
                Some(0x03) => Some(KIND_EBX),
                Some(0x01) => Some(KIND_ECX),
                Some(0x02) => Some(KIND_EDX),
                Some(0x06) => Some(KIND_ESI),
                Some(0x07) => Some(KIND_EDI),
                _ => None,
            };
            if let Some(kind) = kind {
                return Some((kind, pos));
            }
        }
        pos += 1;
    }
    None
}

fn mages_text_x86(input: &dyn ScanInput) -> Vec<HookCandidate> {
    for range in input.ranges() {
        let pos = match dialog_pos(
            range,
            &crate::discovery::BytePattern::must_parse(X86_DIALOG_SIG1),
            X86_DIALOG_SIG1_OFFSET,
        ) {
            Some(pos) => Some(pos),
            None => dialog_pos(
                range,
                &crate::discovery::BytePattern::must_parse(X86_DIALOG_SIG2),
                X86_DIALOG_SIG2_OFFSET,
            ),
        };
        let Some(pos) = pos else {
            continue;
        };
        let hookaddr = pos;
        let Some((kind, pos)) = find_source_register_x86(range, pos) else {
            return Vec::new();
        };
        GAMETYPE.store(gametype_for_x86(pos - range.base), Ordering::Relaxed);
        X86_REG_KIND.store(kind, Ordering::Relaxed);
        return vec![
            HookCandidate {
                address: hookaddr,
                config: mages_text_unfiltered_config(),
            },
            HookCandidate {
                address: pos,
                config: mages_text_filtered_config(),
            },
        ];
    }
    Vec::new()
}

fn mages_mail_x86(input: &dyn ScanInput) -> Option<HookCandidate> {
    for range in input.ranges() {
        for (spec, size) in [(MAIL_SIG1, MAIL_SIG1_SIZE), (MAIL_SIG2, MAIL_SIG2_SIZE)] {
            let pattern = crate::discovery::BytePattern::must_parse(spec);
            let Some(offset) = pattern.find(&range.bytes) else {
                continue;
            };
            let mut addr = range.base + offset + (size - 6);
            let rel = i32_at(range, addr + 1)?;

            addr = ((addr as u32).wrapping_add((rel as u32).wrapping_add(5))) as usize;
            return Some(HookCandidate {
                address: addr,
                config: mages_mail_config(),
            });
        }
    }
    None
}

pub fn mages_x86(input: &dyn ScanInput) -> Vec<HookCandidate> {
    if input.architecture() != Architecture::X86 {
        return Vec::new();
    }
    let mut out = mages_text_x86(input);
    if out.is_empty() {
        return out;
    }
    if let Some(mail) = mages_mail_x86(input) {
        out.push(mail);
    }
    out
}

fn mages_ff2(input: &dyn ScanInput) -> Option<HookCandidate> {
    let start = crate::discovery::BytePattern::must_parse(FF2_START);
    for range in input.ranges() {
        for (spec, back) in FF2_SIGS {
            let pattern = crate::discovery::BytePattern::must_parse(spec);
            let Some(match_offset) = pattern.find(&range.bytes) else {
                continue;
            };
            let match_address = range.base + match_offset;
            let Some(func) =
                reverse_find_in_range_aligned(&start, range, match_address, back, 0, true)
            else {
                continue;
            };
            let gametype = match func - range.base {
                0x66CE0 | 0xAF970 | 0x6C180 => 8,
                0xC8D60 => 9,
                _ => 8,
            };
            GAMETYPE.store(gametype, Ordering::Relaxed);
            return Some(HookCandidate {
                address: func,
                config: mages_x64_rcx_config(),
            });
        }
    }
    None
}

fn mages_ff(input: &dyn ScanInput) -> Option<HookCandidate> {
    for range in input.ranges() {
        let Some(mut pos) = dialog_pos(
            range,
            &crate::discovery::BytePattern::must_parse(X64_DIALOG_SIG),
            X64_DIALOG_SIG_OFFSET,
        ) else {
            continue;
        };
        let mut hit = None;
        for _ in 0..0x200 {
            if dword_at(range, pos).map(|v| v & 0xFF_FFFF) == Some(0x13_B60F) {
                hit = Some(pos);
                break;
            }
            pos += 1;
        }
        let hookaddr = hit?;
        GAMETYPE.store(0, Ordering::Relaxed);
        return Some(HookCandidate {
            address: hookaddr,
            config: mages_x64_rbx_config(),
        });
    }
    None
}

pub fn mages_x64(input: &dyn ScanInput) -> Vec<HookCandidate> {
    if input.architecture() != Architecture::X64 {
        return Vec::new();
    }
    let mut out = Vec::new();
    out.extend(mages_ff2(input));
    out.extend(mages_ff(input));
    out
}
#[cfg(test)]
#[path = "../../tests/unit/engine/mages.rs"]
mod tests;
