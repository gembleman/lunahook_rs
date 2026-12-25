use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_caller_address_after_int3, find_enclosing_aligned_function,
    find_funcstart, find_xref_reverse_checkcallop,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::{HookParam, HookType};
use crate::stringutils;
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

pub const GLYPH_W_MODULE: &str = "gdi32.dll";
pub const GLYPH_W_SYMBOL: &str = "GetGlyphOutlineW";

pub const TEXTMETRICS_MODULE: &str = "gdi32.dll";
pub const TEXTMETRICS_SYMBOL: &str = "GetTextMetricsA";
pub const CHARNEXT_MODULE: &str = "user32.dll";
pub const CHARNEXT_SYMBOL: &str = "CharNextA";

pub const WOLF3_SIG: &str = "C7 45 FC 00 00 00 00 8B 45 94 83 E0 01";

pub const WOLF4_SIG: &str = "C6 45 FC 29 8B 8D E0 EF FF FF E8 ?? ?? ?? ?? 50 8B 4D E8 2B 4D EC";

pub const WOLF5_SIG: &str = "80 38 40 0F 85 ?? ?? ?? ?? 57 68 ?? ?? ?? ?? 8D ?? ?? E8";

pub const WOLF5_1_SIG: &str =
    "6A 01 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 6A 01 6A 00 FF 77 10 FF 77 18 E8";

const WOLF5_1_E8: usize = 22;

pub const WOLF6_SIG: &str = "B8 00 00 00 80 83 C0 23";

pub const WOLF7_SIG: &str = "52 8B 4D F4 E8 ?? ?? ?? ?? 03 45 08 03 45 0C 50 8B 4D F4 E8 ?? ?? ?? ?? 03 45 08 03 45 14 50 E8 ?? ?? ?? ?? 83 C4 0C 8B 45 14";

const WOLF7_ADDR_OFFSET: usize = 31;

pub const GURU_SIG: &str = "50 8D 4D 24 E8 ?? ?? ?? ?? 80 38 40 0F 85 ?? ?? ?? ?? 6A 00 68 ?? ?? ?? ?? 8D 4D 24 E8 ?? ?? ?? ?? 8B F8 83 FF FF 75 ?? 6A 00 68 ?? ?? ?? ?? 8D 4D 24 E8 ?? ?? ?? ?? E9 ?? ?? ?? ?? 8D 47 FF 83 F8 09 7E ?? 83 EC 18";

pub const GURU2_SIG: &str = "57 8D 4D 24 E8 ?? ?? ?? ?? 80 38 40 0F 85 ?? ?? ?? ?? 57 68 ?? ?? ?? ?? 8D 4D 24 E8 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 83 F8 FF 75 ?? 68 ?? ?? ?? ?? 8D 4D 24 E8 ?? ?? ?? ?? E9 ?? ?? ?? ?? 48 83 F8 09 7E ?? 83 EC 18";

pub const WOLF8_SIG: &str = "8B 54 24 0C 8B C2 56 57 8B F1 8D 78 01 0F 1F 00 8A 08 40 84 C9 75 F9 2B C7 8B CE 50 52 FF 74 24 18 FF 74 24 18 E8 ?? ?? ?? ?? 5F 5E C2 0C 00";

pub const WOLF9_SIG: &str = "81 FB FF FF FF 7F 0F 87 A3 00 00 00 8B FB 83 CF 0F 81 FF FF FF FF 7F 76 12 B8 00 00 00 80 BF FF FF FF 7F 50 E8 ?? ?? ?? ?? EB ?? 8B CD B8 FF FF FF 7F D1 E9";
pub const WOLF9_REV_SIG: &str = "53 8B 5C 24 0C 55 56 8B F1";

const WOLF9_REV_WINDOW: usize = 0x50;

pub const WOLF10_SIG: &str = "81 FE 00 04 00 00 7E ?? 68 AF 06 00 00 8D 04 F5 00 00 00 00 68 ?? ?? ?? ?? 50 C7 ?? ?? ?? 01 00 00 00 E8 ?? ?? ?? ??";

pub fn wolf_common_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = String::from_utf8_lossy(buffer.as_bytes()).to_string();
    let has_slash = s.contains('/') || s.contains('\\');
    let extensions = [
        ".png", ".jpg", ".bmp", ".mp3", ".ogg", ".webm", ".mp4", ".sys", ".dat", ".sav", ".otf",
        ".mps",
    ];
    let has_suffix = extensions.iter().any(|ext| s.contains(ext));
    let is_all_ascii = s.bytes().all(|b| b.is_ascii());
    if has_slash && (has_suffix || is_all_ascii) {
        buffer.clear();
    }
}

pub fn wolf_ascii_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let bytes = buffer.as_bytes();
    if !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii()) {
        buffer.clear();
    }
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn digits_end(data: &[u8], mut i: usize) -> usize {
    while i < data.len() && data[i].is_ascii_digit() {
        i += 1;
    }
    i
}

fn remove_all_literal(data: &[u8], lit: &[u8]) -> Vec<u8> {
    if lit.is_empty() || data.len() < lit.len() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        if data[i..].starts_with(lit) {
            i += lit.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

pub fn guruguru_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    wolf_common_filter(buffer, hp);
    if buffer.as_bytes().is_empty() {
        return;
    }
    let mut data = buffer.as_bytes().to_vec();

    if stringutils::start_with_bytes(&data, b"@1") {
        data.drain(..2);
    }

    data = strip_scanner(&data, match_tag_a);

    data = strip_scanner(&data, match_tag_b);

    data = strip_scanner(&data, match_tag_c);

    data = strip_scanner(&data, match_tag_d);

    data = remove_all_literal(&data, b"\\E");

    data = sub_r_replace(&data);

    data = strip_scanner(&data, match_tag_g);
    buffer.assign_vec(data);
}

fn sub_r_replace(data: &[u8]) -> Vec<u8> {
    let head = b"\\r[";
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    'outer: while i < data.len() {
        if data[i..].starts_with(head) {
            let body_start = i + head.len();
            if let Some(comma_rel) = data[body_start..].iter().position(|&b| b == b',') {
                let comma_at = body_start + comma_rel;
                if let Some(bracket_rel) = data[comma_at + 1..].iter().position(|&b| b == b']') {
                    out.extend_from_slice(&data[body_start..comma_at]);
                    i = comma_at + 1 + bracket_rel + 1;
                    continue 'outer;
                }
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

fn strip_scanner(data: &[u8], matcher: fn(&[u8], usize) -> Option<usize>) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        if let Some(end) = matcher(data, i) {
            i = end;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

fn match_tag_a(data: &[u8], i: usize) -> Option<usize> {
    let mut p = i;
    if data.get(p) != Some(&b'\\') {
        return None;
    }
    p += 1;
    if !data.get(p).copied().map(is_word).unwrap_or(false) {
        return None;
    }
    p += 1;
    if data.get(p) != Some(&b'[') || data.get(p + 1) != Some(&b'\\') {
        return None;
    }
    p += 2;
    let start = p;
    while data.get(p).copied().map(is_word).unwrap_or(false) {
        p += 1;
    }
    if p == start || data.get(p) != Some(&b'[') {
        return None;
    }
    p += 1;
    let ds = p;
    p = digits_end(data, p);
    if p == ds || data.get(p) != Some(&b']') || data.get(p + 1) != Some(&b']') {
        return None;
    }
    Some(p + 2)
}

fn match_tag_b(data: &[u8], i: usize) -> Option<usize> {
    let mut p = i;
    if data.get(p) != Some(&b'\\') {
        return None;
    }
    p += 1;
    let start = p;
    while data.get(p).copied().map(is_word).unwrap_or(false) {
        p += 1;
    }
    if p == start || data.get(p) != Some(&b'[') {
        return None;
    }
    p += 1;
    let ds = p;
    p = digits_end(data, p);
    if p == ds || data.get(p) != Some(&b']') {
        return None;
    }
    Some(p + 1)
}

fn match_tag_c(data: &[u8], i: usize) -> Option<usize> {
    if data.get(i) != Some(&b'\\')
        || data.get(i + 1) != Some(&b'-')
        || data.get(i + 2) != Some(&b'[')
    {
        return None;
    }
    let ds = i + 3;
    let de = digits_end(data, ds);
    if de == ds || data.get(de) != Some(&b']') {
        return None;
    }
    Some(de + 1)
}

fn match_tag_d(data: &[u8], i: usize) -> Option<usize> {
    if data.get(i) != Some(&b'/') {
        return None;
    }
    let mut p = i + 1;
    while data.get(p).copied().map(is_word).unwrap_or(false) {
        p += 1;
    }
    if data.get(p) != Some(&b'[') {
        return None;
    }
    p += 1;
    let ds = p;
    p = digits_end(data, p);
    if p == ds || data.get(p) != Some(&b']') {
        return None;
    }
    Some(p + 1)
}

fn match_tag_g(data: &[u8], i: usize) -> Option<usize> {
    if data.get(i) != Some(&b'[') {
        return None;
    }
    let ds = i + 1;
    let de = digits_end(data, ds);
    if de == ds || data.get(de) != Some(&b']') {
        return None;
    }
    Some(de + 1)
}

pub fn wolf8_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::Mutex;
    static LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let mut data: Vec<u8> = buffer
        .as_bytes()
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_digit())
        .collect();
    for lit in [
        &b"G"[..],
        b"@",
        b"\"",
        b" ",
        b"<",
        b"-",
        b"\n",
        "\u{3000}".as_bytes(),
    ] {
        data = remove_all_literal(&data, lit);
    }

    data.retain(|b| !(0x01..=0x20).contains(b));

    if let Some(comma) = data.iter().position(|&b| b == b',')
        && let Some(bracket_rel) = data[comma + 1..].iter().position(|&b| b == b']')
    {
        let end = comma + 1 + bracket_rel + 1;
        data.drain(comma..end);
    }
    if data.is_empty() {
        buffer.clear();
        return;
    }
    let mut last = LAST.lock().expect("wolf8 filter mutex");
    if *last == data {
        buffer.clear();
        return;
    }
    if stringutils::end_with_bytes(last.as_slice(), &data) {
        *last = data.clone();
        buffer.clear();
        return;
    }
    if stringutils::start_with_bytes(&data, last.as_slice()) {
        data.drain(..last.len());
    }
    *last = data.clone();
    buffer.assign_vec(data);
}

impl HookConfig {
    pub fn wolf3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "WolfRPG_String_Copy",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 4 },
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn wolf4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "WolfRPG4",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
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

    pub fn wolf5() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Wolf5",
            hook_type: HookType::USING_STRING
                | HookType::CODEC_UTF8
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_OVERWRITE,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(8))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(wolf_common_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn wolf6() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Wolf6",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(wolf_common_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn wolf9() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "wolf9",
            hook_type: HookType::CODEC_UTF8 | HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(wolf_ascii_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn wolf_old() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "WolfRPG",
            hook_type: HookType::DATA_INDIRECT | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 0 },
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn wolf5_1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Wolf5_1",
            hook_type: HookType::USING_STRING
                | HookType::CODEC_UTF8
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_OVERWRITE,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(7))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(wolf_common_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn embed_wolf() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedWolf",
            hook_type: HookType::USING_STRING
                | HookType::DATA_INDIRECT
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 4 },
            ),
            split: None,
            filter: None,
            text_fun: Some(embed_wolf_text_fun),
            line_separator: &[],
        }
    }

    pub fn wolf7() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Wolf7",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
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

    pub fn guruguru() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GuruGuruSMF4_2",
            hook_type: HookType::CODEC_UTF8 | HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(8))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(guruguru_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn wolf8() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "wolf8",
            hook_type: HookType::CODEC_UTF8 | HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(wolf8_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn wolf10() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "wolf10",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(wolf10_text_fun),
            line_separator: &[],
        }
    }

    fn wolf_glyph_trigger() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GuruGuruSMF4",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(wolf_glyph_trigger_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

fn reg_ecx(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    {
        context.ecx
    }
    #[cfg(target_arch = "x86_64")]
    {
        (context.rcx as u32) as usize
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        0usize
    }
}

fn ltrim_offset(text: &[u8]) -> usize {
    let mut start = 0usize;
    while start < text.len() && text[start] != 0 && text[start] <= 39 {
        start += 1;
    }
    start
}

pub fn embed_wolf_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let self_ptr = reg_ecx(context);
    if self_ptr == 0 {
        return;
    }
    let flag1 = crate::engine::safe_read::u32(self_ptr).unwrap_or(0);
    let text_ptr = crate::engine::safe_read::usize(self_ptr.wrapping_add(4)).unwrap_or(0);
    let size = crate::engine::safe_read::u32(self_ptr.wrapping_add(20)).unwrap_or(0) as usize;
    let capacity = crate::engine::safe_read::u32(self_ptr.wrapping_add(24)).unwrap_or(0) as usize;

    if size == 0 || size > capacity || size >= 0x1000 || text_ptr == 0 {
        return;
    }
    let Some(text) = crate::engine::safe_read::bytes(text_ptr, size + 1) else {
        return;
    };
    if text[size] != 0 || text[..size].contains(&0) {
        return;
    }
    let _ = flag1;
    let start = ltrim_offset(&text);
    if start >= text.len() {
        return;
    }
    buffer.assign_bytes(&text[start..]);
}

static WOLF_EMBEDDED_TEXTS: LazyLock<Mutex<HashSet<Vec<u8>>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub(crate) fn embed_wolf_region(
    translated: &[u8],
    prefix_size: i32,
    capacity: i32,
) -> Option<(Vec<u8>, i32)> {
    if capacity <= 0 {
        return None;
    }
    let new_data = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let copy_len = (new_data.len() + 1).min(capacity as usize);
    let mut region = new_data.to_vec();
    region.push(0);
    region.truncate(copy_len);
    let new_size = new_data.len() as i32 + prefix_size;
    Some((region, new_size))
}

pub(crate) fn embed_wolf_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let self_ptr = reg_ecx(context);
    if self_ptr == 0 {
        return None;
    }
    let text_ptr = crate::engine::safe_read::usize(self_ptr.wrapping_add(4))?;
    let size = crate::engine::safe_read::u32(self_ptr.wrapping_add(20))? as usize;
    let capacity = crate::engine::safe_read::u32(self_ptr.wrapping_add(24))? as usize;
    if size == 0 || size > capacity || size >= 0x1000 || text_ptr == 0 {
        return None;
    }
    let text = crate::engine::safe_read::bytes(text_ptr, size + 1)?;
    if text[size] != 0 || text[..size].contains(&0) {
        return None;
    }
    let start = ltrim_offset(&text[..size]);
    if start >= size {
        return None;
    }
    let original_trimmed = text[start..size].to_vec();

    let Ok(mut seen) = WOLF_EMBEDDED_TEXTS.lock() else {
        return None;
    };
    if seen.contains(&original_trimmed) {
        return None;
    }

    let prefix_size = start as i32;
    let remaining_capacity = capacity as i32 - prefix_size;
    let (region, new_size) = embed_wolf_region(translated, prefix_size, remaining_capacity)?;

    let new_data_full = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    seen.insert(new_data_full.to_vec());
    drop(seen);

    let trimmed_address = text_ptr.checked_add(start)?;
    let size_field_address = self_ptr.checked_add(20)?;

    Some(EmbedWrite {
        ops: vec![
            EmbedOp::InPlace {
                address: trimmed_address,
                bytes: region,
            },
            EmbedOp::InPlace {
                address: size_field_address,
                bytes: new_size.to_ne_bytes().to_vec(),
            },
        ],
    })
}

pub fn wolf10_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(gate) = (unsafe { context.read_stack_slot(6) }) else {
        return;
    };
    if gate != 2 {
        return;
    }
    let ecx = reg_ecx(context);
    if ecx == 0 {
        return;
    }
    let units = crate::engine::safe_read::wide_string(ecx, 1500);
    if units.is_empty() {
        return;
    }
    buffer.assign_utf16(&units);
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WolfAdapter;

impl WolfAdapter {
    pub const fn name(self) -> &'static str {
        "Wolf"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("data.wolf").matches_any(input)
                || FileEvidence::parse("data/*.wolf").matches_any(input)
                || FileEvidence::parse("data/basicdata/cdatabase.dat").matches_any(input)
                || FileEvidence::parse("GuruGuruSMF4.dll").matches_any(input)
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let match_wolf_files = FileEvidence::parse("data.wolf").matches_any(input)
            || FileEvidence::parse("data/*.wolf").matches_any(input)
            || FileEvidence::parse("data/basicdata/cdatabase.dat").matches_any(input)
            || FileEvidence::parse("GuruGuruSMF4.dll").matches_any(input);

        if match_wolf_files {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_with_exports(
        self,
        input: &dyn ScanInput,
        get_text_metrics_a: Option<usize>,
        char_next_a: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        if let Some(func) = get_text_metrics_a {
            scan_old_wolf(input, func, &mut candidates);
        }
        if let Some(func) = char_next_a {
            scan_embed_wolf(input, func, &mut candidates);
        }
        candidates_to_result(candidates)
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat3 = BytePattern::must_parse(WOLF3_SIG);
        let pat4 = BytePattern::must_parse(WOLF4_SIG);
        let pat5 = BytePattern::must_parse(WOLF5_SIG);
        let pat5_1 = BytePattern::must_parse(WOLF5_1_SIG);
        let pat6 = BytePattern::must_parse(WOLF6_SIG);
        let pat7 = BytePattern::must_parse(WOLF7_SIG);
        let pat_guru = BytePattern::must_parse(GURU_SIG);
        let pat_guru2 = BytePattern::must_parse(GURU2_SIG);
        let pat8 = BytePattern::must_parse(WOLF8_SIG);
        let pat9 = BytePattern::must_parse(WOLF9_SIG);
        let pat9_rev = BytePattern::must_parse(WOLF9_REV_SIG);
        let pat10 = BytePattern::must_parse(WOLF10_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat3.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + 41) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::wolf3(),
                    });
                }
            }

            for offset in pat4.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + 16) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::wolf4(),
                    });
                }
            }

            for offset in pat5.scan(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    continue;
                };

                let Some(fn_addr) =
                    find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                let mut hooked = false;
                for off51 in pat5_1.scan(&range.bytes) {
                    let Some(m51) = range.base.checked_add(off51) else {
                        continue;
                    };

                    let Some(rel_bytes) = range
                        .bytes
                        .get(off51 + WOLF5_1_E8 + 1..off51 + WOLF5_1_E8 + 5)
                    else {
                        continue;
                    };
                    let rel = i32::from_le_bytes(rel_bytes.try_into().expect("rel32"));
                    let call_target = (m51 + WOLF5_1_E8)
                        .wrapping_add(5)
                        .wrapping_add_signed(rel as isize);
                    if call_target != fn_addr {
                        continue;
                    }
                    if let Some(hook_at) = m51.checked_add(WOLF5_1_E8) {
                        candidates.push(HookCandidate {
                            address: hook_at,
                            config: HookConfig::wolf5_1(),
                        });
                        hooked = true;
                    }
                    break;
                }
                if !hooked {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::wolf5(),
                    });
                }
            }

            for offset in pat6.scan(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(fn_addr) =
                    find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: fn_addr,
                    config: HookConfig::wolf6(),
                });
            }

            for offset in pat7.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + WOLF7_ADDR_OFFSET) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::wolf7(),
                    });
                }
            }

            let guru_hit = scan_guruguru(range, &pat_guru, &mut candidates);
            if !guru_hit {
                scan_guruguru(range, &pat_guru2, &mut candidates);
            }

            for offset in pat8.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::wolf8(),
                    });
                }
            }

            for offset in pat9.scan(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(rev) = super::scan::reverse_find_in_range_aligned(
                    &pat9_rev,
                    range,
                    match_addr,
                    WOLF9_REV_WINDOW,
                    0,
                    true,
                ) {
                    candidates.push(HookCandidate {
                        address: rev,
                        config: HookConfig::wolf9(),
                    });
                }
            }

            for offset in pat10.scan(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(fn_addr) = find_enclosing_aligned_function(range, match_addr, 0x80) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: fn_addr,
                    config: HookConfig::wolf10(),
                });
            }
        }

        candidates_to_result(candidates)
    }
}

fn candidates_to_result(candidates: Vec<HookCandidate>) -> DiscoveryResult {
    DiscoveryResult::from_candidates(candidates)
}

fn find_call_and_entry_abs_local(range: &super::ScanRange, fun: usize, sig: u32) -> Option<usize> {
    let bytes = &range.bytes;
    let mask = super::scan::sig_mask(sig);
    let size = bytes.len().saturating_sub(4);
    let mut i = 0x1000usize;
    while i < size {
        if bytes.get(i..i + 2) != Some(&[0xff, 0x15]) {
            i += 1;
            continue;
        }
        let Some(disp) = bytes.get(i + 2..i + 6) else {
            break;
        };
        let slot = u32::from_le_bytes(disp.try_into().expect("disp32")) as usize;
        if slot >= range.base && slot <= range.base + size - 4 {
            let Some(slot_value) = bytes.get(slot - range.base..slot - range.base + 4) else {
                i += 1;
                continue;
            };
            if u32::from_le_bytes(slot_value.try_into().expect("4-byte slot")) != fun as u32 {
                i += 6;
                continue;
            }

            let stop = i.saturating_sub(0x800);
            let mut j = i;
            while j > stop {
                if let Some(window) = bytes.get(j..j + 4)
                    && (u32::from_le_bytes(window.try_into().expect("dword")) & mask) == sig
                {
                    return range.base.checked_add(j);
                }
                j -= 1;
            }
            return None;
        } else {
            i += 6;
        }
    }
    None
}

fn find_call_or_jmp_rel_local(range: &super::ScanRange, fun: usize) -> Option<usize> {
    let bytes = &range.bytes;
    let size = bytes.len().saturating_sub(4);
    let mut i = 0x1000usize;
    while i < size {
        if bytes[i] == 0xe8 {
            let Some(rel) = bytes.get(i + 1..i + 5) else {
                break;
            };
            let target = (range.base.wrapping_add(i))
                .wrapping_add(5)
                .wrapping_add(u32::from_le_bytes(rel.try_into().expect("rel32")) as usize);
            if fun == target {
                return range.base.checked_add(i);
            }
            i += 5;
        }
        i += 1;
    }
    None
}

fn scan_old_wolf(input: &dyn ScanInput, get_text_metrics_a: usize, out: &mut Vec<HookCandidate>) {
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(c1) = find_call_and_entry_abs_local(range, get_text_metrics_a, 0xec81) else {
            continue;
        };

        let Some(c2) = find_call_or_jmp_rel_local(range, c1) else {
            continue;
        };

        let start = c2.wrapping_sub(0x100).max(range.base);
        let floor = c2.saturating_sub(0x400).max(range.base);
        let mut i = start;
        while i > floor {
            let idx = i - range.base;
            if idx + 2 <= range.bytes.len()
                && range.bytes[idx] == 0x83
                && range.bytes[idx + 1] == 0xec
            {
                out.push(HookCandidate {
                    address: i,
                    config: HookConfig::wolf_old(),
                });
                return;
            }
            i -= 1;
        }
    }
}

fn scan_embed_wolf(input: &dyn ScanInput, char_next_a: usize, out: &mut Vec<HookCandidate>) {
    use super::scan::{CALLER_SEARCH_SIZE, MEMORY_PADDING_OFFSET};
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(addr) = find_caller_address_after_int3(
            (range, input.readable_main_ranges()),
            Architecture::X86,
            char_next_a,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ) {
            out.push(HookCandidate {
                address: addr,
                config: HookConfig::embed_wolf(),
            });
            return;
        }
    }
}

fn scan_guruguru(
    range: &super::ScanRange,
    pat: &BytePattern,
    out: &mut Vec<HookCandidate>,
) -> bool {
    let Some(offset) = pat.find(&range.bytes) else {
        return false;
    };
    let Some(match_addr) = range.base.checked_add(offset) else {
        return false;
    };
    let funcstart = find_funcstart(range, match_addr, 0x100);
    let aligned = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE);
    let addr = match (funcstart, aligned) {
        (Some(f), Some(a)) => f.max(a),
        (Some(f), None) => f,
        (None, Some(a)) => a,
        (None, None) => return false,
    };
    out.push(HookCandidate {
        address: addr,
        config: HookConfig::guruguru(),
    });
    true
}

static WOLF_GLYPH_TRIGGER_SEEN: LazyLock<Mutex<HashSet<Vec<u16>>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn wolf_glyph_trigger_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    const FPS: [u16; 3] = [b'F' as u16, b'P' as u16, b'S' as u16];
    const VER_LOWER: [u16; 3] = [b'v' as u16, b'e' as u16, b'r' as u16];
    const VER_UPPER: [u16; 3] = [b'V' as u16, b'E' as u16, b'R' as u16];

    let text = buffer.as_utf16().into_owned();
    if stringutils::end_with_utf16(&text, &FPS)
        || stringutils::start_with_utf16(&text, &VER_LOWER)
        || stringutils::start_with_utf16(&text, &VER_UPPER)
    {
        buffer.clear();
        return;
    }
    let Ok(mut seen) = WOLF_GLYPH_TRIGGER_SEEN.lock() else {
        buffer.clear();
        return;
    };
    if !seen.insert(text) {
        buffer.clear();
    }
}

fn live_range(low: usize, high: usize) -> Option<ScanRange> {
    let length = high.checked_sub(low)?;
    let bytes = crate::engine::safe_read::bytes(low, length)?;
    ScanRange::new(low, bytes, true)
}

fn live_enclosing_aligned_function(address: usize, back_range: usize) -> Option<usize> {
    let start = address.saturating_sub(back_range) & !0xf;
    let length = address.checked_sub(start)?.checked_add(0x10)?;
    let range = live_range(start, start.checked_add(length)?)?;
    find_enclosing_aligned_function(&range, address, back_range)
}

fn live_reverse_call_xrefs(target: usize) -> Vec<usize> {
    const XREF_SCAN_RADIUS: usize = 0x100000;
    let from = target.saturating_sub(XREF_SCAN_RADIUS);
    let to = target.saturating_add(XREF_SCAN_RADIUS);
    let Some(range) = live_range(from, to) else {
        return Vec::new();
    };
    find_xref_reverse_checkcallop(&range, target, from, to, 0xe8)
}

fn live_funcstart(address: usize, back_range: usize) -> Option<usize> {
    let low = address.saturating_sub(back_range);
    let range = live_range(low, address)?;
    find_funcstart(&range, address, back_range)
}

fn wolf_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    let stack = context.hook().stack as usize;
    let Some(return_address) = crate::engine::safe_read::usize(stack) else {
        return TriggerOutcome::Miss;
    };
    let Some(addr) = live_enclosing_aligned_function(return_address, 0x500) else {
        return TriggerOutcome::Miss;
    };
    let xrefs = live_reverse_call_xrefs(addr);
    if xrefs.len() != 1 {
        return TriggerOutcome::Miss;
    }
    let Some(addr) = live_enclosing_aligned_function(xrefs[0], MAX_FUNCTION_SIZE) else {
        return TriggerOutcome::Miss;
    };
    let xrefs2 = live_reverse_call_xrefs(addr);
    if xrefs2.len() != 2 {
        return TriggerOutcome::Miss;
    }
    let Some(addr) = live_funcstart(xrefs2[1], 0x300) else {
        return TriggerOutcome::Miss;
    };
    context.install(HookCandidate {
        address: addr,
        config: HookConfig::wolf_glyph_trigger(),
    });
    TriggerOutcome::Matched
}

pub fn wolf_glyph_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        GLYPH_W_MODULE,
        GLYPH_W_SYMBOL,
        TriggerRearmPolicy::Never,
        wolf_trigger,
    )
}

#[cfg(test)]
#[path = "../../tests/unit/engine/wolf.rs"]
mod tests;
