use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_caller_address_after_int3, find_enclosing_aligned_function,
    reverse_find_in_range,
};
use super::text_union::text_union_set_text_ops;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::engine::pipeline::FIXED_SPLIT_VALUE;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType, TextFun};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

pub const WILLPLUS1_SIG: &str = "81 EC B4 00 00 00 8B 84 24 C4 00 00 00 53";
pub const WILLPLUS4_SIG: &str = "81 EC 84 00 00 00 53 56 57 8B 7C 24 94";
pub const WILLPLUS_19915_SIG: &str = "8B 45 ?? 83 F8 0F 76 ?? 8D 48 01 8B C6 81 F9 00 10 00 00 72 ?? 8B 70 FC 83 C1 23 2B C6 83 C0 FC 83 F8 1F 76 06 FF 15 ?? ?? ?? ??";

const MEMCPY_SIG: &str = "8B 00 FF 76 FC 8B CF 50";
const ANSI_SCENARIO_SIG: &str = "81 EC 14 08 00 00";
const ANSI_PATCH_SIG: &str = "6A 00 FF 75 08 E8 AA FF FF FF";
const WIDE_SCENARIO_1_SIG: &str = "83 C0 20 33 D2 8B C1 C7 84 24 E0 01 00 00 07 00 00 00";
const WIDE_SCENARIO_2_SIG: &str = "8B C7 C7 84 24 E0 01 00 00 07 00 00 00";
const WIDE_NAME_SIG: &str = "33 DB 33 D2 8B C1 C7 84 24 88 00 00 00 07 00 00 00";
const WIDE_OTHER_SIG: &str = "83 C0 10 52 8D 8C 24 7C 04 00 00 8D 74 24 4C";
const WIDE_DYNAMIC_SIG: &str = "81 ?? 00 30 00 00";
const EMBED_3_SIG_1: &str = "C7 45 FC 00 00 00 00 33 C9 C7 47 78 00 00 00 00";
const EMBED_3_SIG_2: &str = "C7 45 FC 00 00 00 00 0F 57 C0 C7 47 78 00 00 00 00";
const EXTRA_2_SIG: &str = "3D ?? ?? 00 00 72 ?? 3D ?? ?? 00 00 77";
const WILLPLUS_6_SIG: &str = "6A 01 68 7C 47 55 00 33 C0 8B D6 E8 ?? ?? ?? ?? 83 F8 FF 75 DC";
const WILL_X_SIG: &str = "81 FE 94 81 00 00 74 ?? 81 FE 74 84 00 00 74 ?? 81 FE 97 81 00 00 74 ?? 81 FE 90 81 00 00 74 ?? 81 FE 59 81 00 00 74 ?? 81 FE 96 81 00 00";
const WILLPLUS_5_SIG: &str = "E8 ?? ?? ?? ?? 8B 4B 08 89 8F ?? ?? ?? ?? 85 C9 74 04";
const WILLPLUS_7_SIG_1: &str =
    "8D ?? C2 19 FF FF 81 ?? 19 01 00 00 77 ?? ?? ?? ?? ?? ?? AD 8A 00 00";
const WILLPLUS_7_SIG_2: &str =
    "8D ?? C2 19 FF FF 3D 19 01 00 00 77 ?? 8B 55 B8 C7 45 BC 18 FF 00 00 85 D2 74 ??";
const WILLPLUS_1610_SIG: &str =
    "8D 78 01 8D A4 24 00 00 00 00 8A 10 40 84 D2 75 F9 2B C7 50 51 8D 4C 24 ?? E8 ?? ?? ?? ??";
const EMBED_3_PROLOGUE: &str = "53 8B DC 83";
const LINE_SEPARATOR: &[u16] = &[b'\\' as u16, b'n' as u16];
pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_A_SYMBOL: &str = "GetGlyphOutlineA";

fn stack(slot: usize) -> ExtractionSource {
    ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot)))
}

fn config(
    name: &'static str,
    mut hook_type: HookType,
    source: ExtractionSource,
    encoding: SourceEncoding,
) -> HookConfig {
    match encoding {
        SourceEncoding::Utf8 => hook_type |= HookType::CODEC_UTF8,
        SourceEncoding::Utf16 => hook_type |= HookType::CODEC_UTF16,
        SourceEncoding::Utf32 => hook_type |= HookType::CODEC_UTF32,
        SourceEncoding::Ansi { .. } => {}
    }
    let mut extraction = ExtractionSpec::new(source, encoding, Indirection::Direct);
    if hook_type.contains(HookType::USING_CHAR) || !hook_type.contains(HookType::USING_STRING) {
        extraction.read = TextReadOptions {
            mode: TextReadMode::SingleChar,
            invalid: InvalidEncodingPolicy::Reject,
        };
    }
    HookConfig {
        architecture: Architecture::X86,
        name,
        hook_type,
        extraction,
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn string_config(
    name: &'static str,
    flags: HookType,
    source: ExtractionSource,
    encoding: SourceEncoding,
) -> HookConfig {
    config(name, flags | HookType::USING_STRING, source, encoding)
}

fn ascii_trim_bounds(bytes: &[u8]) -> (usize, usize) {
    let mut first = 0;
    while first + 1 < bytes.len() && bytes[first] == b'%' && bytes[first + 1].is_ascii_uppercase() {
        first += 2;
        while first < bytes.len() && bytes[first].is_ascii_uppercase() {
            first += 1;
        }
    }
    let mut last = bytes.len();
    for index in (first..bytes.len()).rev() {
        let ch = bytes[index];
        if ch.is_ascii_uppercase() {
            continue;
        }
        if ch == b'%' {
            last = index;
            continue;
        }
        break;
    }
    (first, last)
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let (first, last) = ascii_trim_bounds(bytes);
    &bytes[first..last]
}

pub(crate) fn utf16_trim_bounds(units: &[u16]) -> (usize, usize) {
    let upper = |ch: u16| ch <= u8::MAX as u16 && (ch as u8).is_ascii_uppercase();
    let mut first = 0;
    while first + 1 < units.len() && units[first] == b'%' as u16 && upper(units[first + 1]) {
        first += 2;
        while first < units.len() && upper(units[first]) {
            first += 1;
        }
    }
    let mut last = units.len();
    for index in (first..units.len()).rev() {
        if upper(units[index]) {
            continue;
        }
        if units[index] == b'%' as u16 {
            last = index;
            continue;
        }
        break;
    }
    (first, last)
}

fn trim_utf16(units: &[u16]) -> &[u16] {
    let (first, last) = utf16_trim_bounds(units);
    &units[first..last]
}

pub(crate) fn prefixappendfix_utf16(origin: &[u16], translated: &[u16]) -> Vec<u16> {
    let (start, end) = utf16_trim_bounds(origin);
    let mut result = Vec::with_capacity(start + translated.len() + (origin.len() - end));
    result.extend_from_slice(&origin[..start]);
    result.extend_from_slice(translated);
    result.extend_from_slice(&origin[end..]);
    result
}

pub(crate) fn translated_utf16(translated: &[u8]) -> Vec<u16> {
    translated
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&unit| unit != 0)
        .collect()
}

pub(crate) fn utf16_null_terminated_bytes(units: &[u16]) -> Vec<u8> {
    let max_units = (crate::protocol::TEXT_BUFFER_SIZE / 2).saturating_sub(1);
    let mut bytes = Vec::with_capacity(units.len().min(max_units) * 2 + 2);
    for &unit in units.iter().take(max_units) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

fn text_hook_w_units(address: usize, translated: &[u8]) -> Option<Vec<u16>> {
    if address == 0 {
        return None;
    }
    let origin =
        crate::engine::safe_read::wide_string(address, crate::protocol::TEXT_BUFFER_SIZE / 2);
    if origin.is_empty() {
        return None;
    }
    let (start, end) = utf16_trim_bounds(&origin);
    if end <= start {
        return None;
    }
    let new_units = translated_utf16(translated);
    if new_units == origin[start..end] {
        return None;
    }
    let mut result = Vec::with_capacity(start + new_units.len() + (origin.len() - end));
    result.extend_from_slice(&origin[..start]);
    result.extend_from_slice(&new_units);
    result.extend_from_slice(&origin[end..]);
    Some(result)
}

fn text_hook_w_embed(address: usize, register: Register, translated: &[u8]) -> Option<EmbedWrite> {
    let units = text_hook_w_units(address, translated)?;
    Some(EmbedWrite::register(
        register,
        utf16_null_terminated_bytes(&units),
    ))
}

pub(crate) fn willplus_w1_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    text_hook_w_embed(ecx(context), Register::Ecx, translated)
}

pub(crate) fn willplus_w2_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    text_hook_w_embed(edi(context), Register::Edi, translated)
}

pub(crate) fn willplus_w3_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    text_hook_w_embed(ecx(context), Register::Ecx, translated)
}

pub(crate) fn willplus_w4_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    text_hook_w_embed(edx(context), Register::Edx, translated)
}

pub(crate) fn willplus3_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let slot_address = context.stack_slot_address(7)?;
    let origin_address = crate::engine::safe_read::usize(slot_address)?;
    if origin_address == 0 {
        return None;
    }
    let origin = crate::engine::safe_read::wide_string(
        origin_address,
        crate::protocol::TEXT_BUFFER_SIZE / 2,
    );
    if origin.is_empty() {
        return None;
    }
    let new_units = translated_utf16(translated);
    let rebuilt = prefixappendfix_utf16(&origin, &new_units);
    Some(EmbedWrite::memory(
        slot_address,
        utf16_null_terminated_bytes(&rebuilt),
    ))
}

pub(crate) fn willplus_19915_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let origin_address = eax(context);
    if origin_address == 0 {
        return None;
    }
    let origin = crate::engine::safe_read::wide_string(
        origin_address,
        crate::protocol::TEXT_BUFFER_SIZE / 2,
    );
    if origin.is_empty() {
        return None;
    }
    let new_units = translated_utf16(translated);
    let rebuilt = prefixappendfix_utf16(&origin, &new_units);
    Some(EmbedWrite::register(
        Register::Eax,
        utf16_null_terminated_bytes(&rebuilt),
    ))
}

pub(crate) fn willplus_1610_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let origin_address = edx(context);
    if origin_address == 0 {
        return None;
    }
    let origin = crate::engine::safe_read::wide_string(
        origin_address,
        crate::protocol::TEXT_BUFFER_SIZE / 2,
    );
    if origin.is_empty() {
        return None;
    }
    let new_units = translated_utf16(translated);
    let rebuilt = prefixappendfix_utf16(&origin, &new_units);
    Some(EmbedWrite::register(
        Register::Edx,
        utf16_null_terminated_bytes(&rebuilt),
    ))
}

#[cfg(target_arch = "x86")]
fn eax(context: &HookContext) -> usize {
    context.eax
}
#[cfg(target_arch = "x86_64")]
fn eax(context: &HookContext) -> usize {
    context.rax
}
#[cfg(target_arch = "x86")]
fn ecx(context: &HookContext) -> usize {
    context.ecx
}
#[cfg(target_arch = "x86_64")]
fn ecx(context: &HookContext) -> usize {
    context.rcx
}
#[cfg(target_arch = "x86")]
fn edi(context: &HookContext) -> usize {
    context.edi
}
#[cfg(target_arch = "x86_64")]
fn edi(context: &HookContext) -> usize {
    context.rdi
}
#[cfg(target_arch = "x86")]
fn edx(context: &HookContext) -> usize {
    context.edx
}
#[cfg(target_arch = "x86_64")]
fn edx(context: &HookContext) -> usize {
    context.rdx
}

pub(crate) fn willplus_a_rebuild(translated: &[u8], suffix: &[u8], capacity: usize) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut new_data = Vec::with_capacity(translated.len() + suffix.len() + 1);
    new_data.extend_from_slice(translated);
    new_data.extend_from_slice(suffix);
    new_data.truncate(capacity);
    new_data.push(0);
    new_data
}

pub(crate) fn willplus_a_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let text_address = eax(context);
    if text_address == 0 || !crate::discovery::is_address_writable(text_address) {
        return None;
    }
    let origin = crate::engine::safe_read::c_string(text_address, 16 * 1024);
    if origin.is_empty() {
        return None;
    }
    let (start, end) = ascii_trim_bounds(&origin);
    if end <= start {
        return None;
    }
    let suffix = &origin[end..];
    let capacity = origin.len();
    let bytes = willplus_a_rebuild(translated, suffix, capacity);
    Some(EmbedWrite::in_place(text_address, bytes))
}

fn ansi_scenario(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let text = crate::engine::safe_read::c_string(eax(context), 16 * 1024);
    let text = trim_ascii(&text);
    if !text.is_empty() {
        buffer.assign_bytes(text);
        *split = Some(FIXED_SPLIT_VALUE);
    }
}

const OTHER_ANSI_TEXT_STACK_SLOT: usize = 8;

fn other_ansi_text(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let arg1 = context
        .stack_slot_address(1)
        .and_then(crate::engine::safe_read::usize)
        .unwrap_or(0);
    if arg1 == 3 {
        return;
    }
    let text = context
        .stack_slot_address(OTHER_ANSI_TEXT_STACK_SLOT)
        .and_then(crate::engine::safe_read::usize)
        .map(|address| crate::engine::safe_read::c_string(address, 16 * 1024))
        .unwrap_or_default();
    if text.len() > 2 {
        buffer.assign_bytes(&text);
        *split = Some(FIXED_SPLIT_VALUE << 2);
    }
}

fn wide_text(address: usize, buffer: &mut FilterBuffer, split: &mut Option<usize>, value: usize) {
    let text = crate::engine::safe_read::wide_string(address, 16 * 1024);
    let text = trim_utf16(&text);
    if !text.is_empty() {
        buffer.assign_utf16(text);
        *split = Some(value);
    }
}

fn wide_scenario(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    wide_text(ecx(context), buffer, split, FIXED_SPLIT_VALUE);
}

fn wide_scenario_from_edi(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    wide_text(edi(context), buffer, split, FIXED_SPLIT_VALUE);
}

fn wide_name(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    wide_text(ecx(context), buffer, split, FIXED_SPLIT_VALUE << 1);
}

fn read_text_union_w(address: usize) -> Vec<u16> {
    let Some(size) = crate::engine::safe_read::u32(address.wrapping_add(0x10)) else {
        return Vec::new();
    };
    let Some(capacity) = crate::engine::safe_read::u32(address.wrapping_add(0x14)) else {
        return Vec::new();
    };
    if size == 0 || size > capacity {
        return Vec::new();
    }
    let text = if capacity < 8 {
        address
    } else {
        crate::engine::safe_read::usize(address).unwrap_or(0)
    };
    crate::engine::safe_read::wide_string(text, size as usize)
}

fn willplus5_text(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let text = read_text_union_w(ecx(context));
    if !text.is_empty() {
        buffer.assign_utf16(&text);
        #[cfg(target_arch = "x86")]
        {
            *split = Some(context.ebx);
        }
        #[cfg(target_arch = "x86_64")]
        {
            *split = Some(context.rbx);
        }
    }
}

pub(crate) fn willplus5_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let object_address = ecx(context);
    let units = translated_utf16(translated);
    let bytes: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let ops = text_union_set_text_ops(object_address, &bytes, 2)?;
    Some(EmbedWrite { ops })
}

fn extra_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let (pairs, _) = buffer.as_bytes().as_chunks::<2>();
    let units: Vec<u16> = pairs
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut text = String::from_utf16_lossy(&units);
    for (pattern, replacement) in [
        (r"%XS..", ""),
        (r"\\n　*", ""),
        (r"\{(.*?):.*?\}", "$1"),
        (r"\{(.*?);.*?\}", "$1"),
        (r"%[A-Z]+", ""),
    ] {
        text = regex::Regex::new(pattern)
            .expect("고정 정규식")
            .replace_all(&text, replacement)
            .into_owned();
    }
    buffer.assign_utf16(&text.encode_utf16().collect::<Vec<_>>());
}

fn callback_config(name: &'static str, encoding: SourceEncoding, fun: TextFun) -> HookConfig {
    let mut cfg = string_config(
        name,
        HookType::NO_CONTEXT,
        ExtractionSource::Register(Register::Eax),
        encoding,
    );
    cfg.text_fun = Some(fun);
    cfg
}

impl HookConfig {
    pub fn willplus_x86_main() -> Self {
        let mut cfg = string_config(
            "WillPlus",
            HookType::USING_SPLIT,
            stack(8),
            SourceEncoding::Ansi { codepage: 0 },
        );
        cfg.split = Some(SplitSpec {
            source: stack(1),
            indirect: None,
        });
        cfg
    }

    pub fn willplus_x86_4() -> Self {
        string_config(
            "WillPlus4",
            HookType::empty(),
            stack(8),
            SourceEncoding::Ansi { codepage: 0 },
        )
    }

    pub fn willplus_x86_19915() -> Self {
        let mut cfg = string_config(
            "WillPlus_1.9.9.15",
            HookType::EMBED_ABLE,
            ExtractionSource::Register(Register::Eax),
            SourceEncoding::Utf16,
        );
        cfg.filter = Some(extra_filter);
        cfg
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WillPlus32Adapter;

impl WillPlus32Adapter {
    pub const fn name(self) -> &'static str {
        "WillPlus"
    }
    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("Rio.arc").matches_any(input)
                && FileEvidence::parse("Chip*.arc").matches_any(input)
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Rio.arc").matches_any(input)
            && FileEvidence::parse("Chip*.arc").matches_any(input)
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|range| range.executable) {
            discover_range(range, &mut candidates);
        }
        DiscoveryResult::from_candidates(candidates)
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        glyph_outline_a: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = self.discover(input).candidates().to_vec();
        let has_ansi_scenario = candidates
            .iter()
            .any(|candidate| candidate.config.name == "EmbedWillplusA");
        if has_ansi_scenario && let Some(glyph) = glyph_outline_a {
            for range in input.ranges().iter().filter(|range| range.executable) {
                if let Some(address) = find_caller_address_after_int3(
                    (range, input.readable_main_ranges()),
                    Architecture::X86,
                    glyph,
                    MAX_FUNCTION_SIZE,
                    0,
                ) {
                    let mut cfg = callback_config(
                        "EmbedWillplus_other",
                        SourceEncoding::Ansi { codepage: 0 },
                        other_ansi_text,
                    );
                    cfg.hook_type |= HookType::EMBED_ABLE
                        | HookType::EMBED_DYNA_SJIS
                        | HookType::EMBED_AFTER_OVERWRITE;
                    cfg.extraction.source = stack(OTHER_ANSI_TEXT_STACK_SLOT);
                    candidates.push(HookCandidate {
                        address,
                        config: cfg,
                    });
                    break;
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn push_matches(range: &ScanRange, spec: &str, config: HookConfig, out: &mut Vec<HookCandidate>) {
    for offset in BytePattern::must_parse(spec).scan(&range.bytes) {
        if let Some(address) = range.base.checked_add(offset) {
            out.push(HookCandidate { address, config });
        }
    }
}

fn register_from_modrm(byte: u8) -> Register {
    match byte & 7 {
        0 => Register::Eax,
        1 => Register::Ecx,
        2 => Register::Edx,
        3 => Register::Ebx,
        4 => Register::Esp,
        5 => Register::Ebp,
        6 => Register::Esi,
        _ => Register::Edi,
    }
}

fn discover_range(range: &ScanRange, out: &mut Vec<HookCandidate>) {
    push_matches(range, WILLPLUS1_SIG, HookConfig::willplus_x86_main(), out);
    push_matches(range, WILLPLUS4_SIG, HookConfig::willplus_x86_4(), out);

    let mut memcpy = string_config(
        "WillPlus3_memcpy",
        HookType::NO_CONTEXT,
        ExtractionSource::Register(Register::Eax),
        SourceEncoding::Utf16,
    );
    memcpy.filter = Some(extra_filter);
    for offset in BytePattern::must_parse(MEMCPY_SIG).scan(&range.bytes) {
        if let Some(address) = range.base.checked_add(offset + 2) {
            out.push(HookCandidate {
                address,
                config: memcpy,
            });
        }
    }

    let mut ansi = callback_config(
        "EmbedWillplusA",
        SourceEncoding::Ansi { codepage: 0 },
        ansi_scenario,
    );
    ansi.hook_type |= HookType::EMBED_ABLE;
    ansi.line_separator = LINE_SEPARATOR;
    if BytePattern::must_parse(ANSI_PATCH_SIG)
        .find(&range.bytes)
        .is_some()
    {
        ansi.hook_type |= HookType::EMBED_DYNA_SJIS;
    }
    push_matches(range, ANSI_SCENARIO_SIG, ansi, out);

    let mut scenario_1 = callback_config("EmbedWillplusW1", SourceEncoding::Utf16, wide_scenario);
    scenario_1.hook_type |= HookType::EMBED_ABLE;
    scenario_1.line_separator = LINE_SEPARATOR;
    push_matches(range, WIDE_SCENARIO_1_SIG, scenario_1, out);

    let mut scenario_2 = callback_config(
        "EmbedWillplusW2",
        SourceEncoding::Utf16,
        wide_scenario_from_edi,
    );
    scenario_2.hook_type |= HookType::EMBED_ABLE;
    scenario_2.line_separator = LINE_SEPARATOR;
    push_matches(range, WIDE_SCENARIO_2_SIG, scenario_2, out);

    let mut name = callback_config("EmbedWillplusW3", SourceEncoding::Utf16, wide_name);
    name.hook_type |= HookType::EMBED_ABLE;
    name.line_separator = LINE_SEPARATOR;
    push_matches(range, WIDE_NAME_SIG, name, out);

    let mut other = string_config(
        "EmbedWillplusW4",
        HookType::NO_CONTEXT | HookType::EMBED_ABLE,
        ExtractionSource::Register(Register::Edx),
        SourceEncoding::Utf16,
    );
    other.line_separator = LINE_SEPARATOR;
    push_matches(range, WIDE_OTHER_SIG, other, out);

    for offset in BytePattern::must_parse(WIDE_DYNAMIC_SIG).scan(&range.bytes) {
        if (0xf9..=0xff).contains(&range.bytes[offset + 1])
            && offset + 13 <= range.bytes.len()
            && range.bytes[offset + 11..offset + 13] == [0x85, 0xc9]
            && let Some(address) = range.base.checked_add(offset + 8)
        {
            let register = register_from_modrm(range.bytes[offset + 1]);
            out.push(HookCandidate {
                address,
                config: config(
                    "WillPlus3",
                    HookType::CODEC_UTF16,
                    ExtractionSource::Register(register),
                    SourceEncoding::Utf16,
                ),
            });
        }
    }

    let prologue = BytePattern::must_parse(EMBED_3_PROLOGUE);
    for spec in [EMBED_3_SIG_1, EMBED_3_SIG_2] {
        for offset in BytePattern::must_parse(spec).scan(&range.bytes) {
            let Some(matched) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(address) = reverse_find_in_range(&prologue, range, matched, MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            let mut cfg = string_config(
                "EmbedWillplus3",
                HookType::EMBED_ABLE,
                stack(7),
                SourceEncoding::Utf16,
            );
            cfg.split = Some(SplitSpec {
                source: stack(1),
                indirect: None,
            });
            cfg.filter = Some(extra_filter);
            cfg.line_separator = LINE_SEPARATOR;
            out.push(HookCandidate {
                address,
                config: cfg,
            });
        }
    }

    push_matches(
        range,
        EXTRA_2_SIG,
        config(
            "WillPlus_extra2",
            HookType::CODEC_UTF16,
            ExtractionSource::Register(Register::Eax),
            SourceEncoding::Utf16,
        ),
        out,
    );

    let six = BytePattern::must_parse(WILLPLUS_6_SIG);
    for offset in six.scan(&range.bytes) {
        if let Some(address) = range.base.checked_add(offset + six.len()) {
            out.push(HookCandidate {
                address,
                config: string_config(
                    "WillPlus6",
                    HookType::empty(),
                    stack(6),
                    SourceEncoding::Utf16,
                ),
            });
        }
    }

    for offset in BytePattern::must_parse(WILL_X_SIG).scan(&range.bytes) {
        let Some(address) = range.base.checked_add(offset) else {
            continue;
        };
        out.push(HookCandidate {
            address,
            config: config(
                "willAN",
                HookType::NO_CONTEXT | HookType::CODEC_ANSI_BE,
                ExtractionSource::Register(Register::Esi),
                SourceEncoding::Ansi { codepage: 0 },
            ),
        });
        if let Some(function) = find_enclosing_aligned_function(range, address, MAX_FUNCTION_SIZE) {
            out.push(HookCandidate {
                address: function,
                config: string_config(
                    "willS",
                    HookType::empty(),
                    stack(7),
                    SourceEncoding::Ansi { codepage: 0 },
                ),
            });
        }
    }

    for offset in BytePattern::must_parse(WILLPLUS_5_SIG).scan(&range.bytes) {
        if offset + 5 > range.bytes.len() {
            continue;
        }
        let rel = i32::from_le_bytes(
            range.bytes[offset + 1..offset + 5]
                .try_into()
                .expect("상대 주소"),
        );
        let Some(next) = range.base.checked_add(offset + 5) else {
            continue;
        };
        let address = next.wrapping_add(rel as isize as usize);
        let mut cfg = string_config(
            "WillPlus5",
            HookType::EMBED_ABLE,
            ExtractionSource::Register(Register::Ecx),
            SourceEncoding::Utf16,
        );
        cfg.text_fun = Some(willplus5_text);
        cfg.split = Some(SplitSpec {
            source: ExtractionSource::Register(Register::Ebx),
            indirect: None,
        });
        out.push(HookCandidate {
            address,
            config: cfg,
        });
    }

    for spec in [WILLPLUS_7_SIG_1, WILLPLUS_7_SIG_2] {
        for offset in BytePattern::must_parse(spec).scan(&range.bytes) {
            let register = register_from_modrm(range.bytes[offset + 1]);
            if let Some(address) = range.base.checked_add(offset) {
                out.push(HookCandidate {
                    address,
                    config: config(
                        "WillPlus7",
                        HookType::CODEC_UTF16 | HookType::USING_CHAR,
                        ExtractionSource::Register(register),
                        SourceEncoding::Utf16,
                    ),
                });
            }
        }
    }

    for offset in BytePattern::must_parse(WILLPLUS_19915_SIG).scan(&range.bytes) {
        let Some(matched) = range.base.checked_add(offset) else {
            continue;
        };
        if let Some(address) = find_enclosing_aligned_function(range, matched, 0x100) {
            out.push(HookCandidate {
                address,
                config: HookConfig::willplus_x86_19915(),
            });
        }
    }

    for offset in BytePattern::must_parse(WILLPLUS_1610_SIG).scan(&range.bytes) {
        let Some(matched) = range.base.checked_add(offset) else {
            continue;
        };
        if let Some(address) = find_enclosing_aligned_function(range, matched, 0x100) {
            let mut cfg = string_config(
                "WillPlus.1.6.1.0",
                HookType::NO_CONTEXT | HookType::EMBED_ABLE,
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Utf16,
            );
            cfg.filter = Some(extra_filter);
            out.push(HookCandidate {
                address,
                config: cfg,
            });
        }
    }
}

super::impl_engine_adapter!(WillPlus32Adapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/willplus_x86.rs"]
mod tests;
