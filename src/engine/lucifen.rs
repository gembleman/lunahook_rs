use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    LengthOffset, Register, SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_caller_address, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;
use std::num::NonZeroI16;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const GDI_MODULE: &str = "gdi32.dll";
pub const GETTEXTEXTENT_SYMBOL: &str = "GetTextExtentPoint32A";
pub const GETGLYPHOUTLINE_SYMBOL: &str = "GetGlyphOutlineA";

pub const NAVEL_SIG: &str = "50 FF 15 FC D0 4E 00 03 F0 83 C3 04 B1 01";

pub const SCENARIO_SIG: &str = "E8 ?? ?? ?? ?? 89 87 ?? ?? ?? ?? 8D 86 ?? ?? ?? ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? 8D 9E ?? ?? ?? ?? 8D 86 ?? ?? ?? ?? 53 50 8B CF 89 44 24 ?? E8";

pub const CHOICE_SIG: &str = "FF 90 84 00 00 00 8A 44 24 13";

pub const ATTACH11_SIG: &str = "83 EC 14 33 D2 55 56 8B 74 24 20 8B E9 3B F2 0F 84 55 02 00 00 39 55 08 0F 84 4C 02 00 00 8B 85 74 20 00 00";

const SCENARIO_OFFSET_AT: usize = 13;
const NAME_OFFSET_AT: usize = 34;

const ENGINE_OTHER_ROLE: usize = 3;

const ENGINE_SCENARIO_ROLE: usize = 1;

pub static SCENARIO_OFFSET: AtomicUsize = AtomicUsize::new(0);

fn read_u8_at(addr: usize) -> u8 {
    crate::engine::safe_read::u8(addr).unwrap_or(0)
}

fn read_u32_at(addr: usize) -> usize {
    crate::engine::safe_read::u32(addr).unwrap_or(0) as usize
}

fn read_cstr_bounded(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn ltrim_scenario_text(mut p: usize) -> usize {
    while read_u8_at(p) == 0 && read_u8_at(p + 1) == 0x5b && (read_u8_at(p + 2) as i8) > 0 {
        p += read_u8_at(p + 2) as usize + 2;
    }
    p
}

fn parse_scenario_text(mut p: usize, end: Option<usize>, cap: usize) -> Vec<u8> {
    let full = read_cstr_bounded(p, cap);
    let mut size = full.len();
    if let Some(end) = end
        && end > p
        && end - p < size
    {
        size = end - p;
    }
    let mut ret: Vec<u8> = full[..size].to_vec();

    p += ret.len();
    while end.is_none_or(|end| p < end)
        && read_u8_at(p + 1) == 0x5b
        && (read_u8_at(p + 2) as i8) > 0
    {
        p += read_u8_at(p + 2) as usize + 2;
        let seg_full = read_cstr_bounded(p, cap);
        let mut seg = seg_full.len();
        if let Some(end) = end
            && end > p
            && end - p < seg
        {
            seg = end - p;
        }
        ret.extend_from_slice(&seg_full[..seg]);
        p += ret.len();
    }
    ret
}

pub fn navel_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let arg1 = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    if arg1 == 0 {
        return;
    }
    let mut text = read_cstr_bounded(arg1, 16 * 1024);
    if let Some(pos) = find_subslice(&text, b"$&") {
        text.drain(..pos + 2);
    }
    if text.last() == Some(&b'$') {
        text.pop();
    }
    buffer.assign_bytes(&text);
}

pub fn lucifen_scenario_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let ecx = context.ecx;
    #[cfg(target_arch = "x86_64")]
    let ecx = context.rcx;

    let offset = SCENARIO_OFFSET.load(Ordering::Relaxed);
    let text = ecx.wrapping_add(offset);

    let scenario_end = crate::discovery::readable_span_from(text.wrapping_add(0x1000))
        .filter(|span| span.len() >= 4)
        .map(|_| read_u32_at(text.wrapping_add(0x1000)))
        .filter(|&end| end != 0);

    *split = Some(ENGINE_SCENARIO_ROLE);
    let text = ltrim_scenario_text(text);
    if read_u8_at(text) == 0 {
        return;
    }
    let data = parse_scenario_text(text, scenario_end.filter(|&end| end > text), 16 * 1024);
    buffer.assign_bytes(&data);
}

pub fn lucifen_choice_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let text = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    if text == 0 || read_u8_at(text) == 0 {
        return;
    }
    *split = Some(ENGINE_OTHER_ROLE);
    buffer.assign_bytes(&read_cstr_bounded(text, 16 * 1024));
}

pub fn lucifen11_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let text = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    if text == 0 || read_cstr_bounded(text, 16 * 1024).len() <= 2 {
        return;
    }
    *split = Some(ENGINE_OTHER_ROLE);
    buffer.assign_bytes(&read_cstr_bounded(text, 16 * 1024));
}

fn lucifen_is_lead_byte(byte: u8) -> bool {
    byte > 127 && !(0xa1..=0xdf).contains(&byte)
}

pub(crate) fn lucifen_replace_newlines(data: &[u8]) -> Vec<u8> {
    const NEWLINE_MARKER: &[u8] = b"\x00\x5b\x0c\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00";
    let mut ret = Vec::with_capacity(data.len());
    let mut p = 0usize;
    while p < data.len() {
        if data[p] == b'\n' {
            ret.extend_from_slice(NEWLINE_MARKER);
            p += 1;
        } else {
            ret.push(data[p]);
            p += 1;
            if p < data.len() && lucifen_is_lead_byte(data[p - 1]) {
                ret.push(data[p]);
                p += 1;
            }
        }
    }
    ret
}

pub(crate) fn lucifen_scenario_region(new_data: &[u8], zero_len: usize) -> Vec<u8> {
    let total_len = (new_data.len() + 1).max(zero_len);
    let mut region = vec![0u8; total_len];
    region[..new_data.len()].copy_from_slice(new_data);
    region
}

pub(crate) fn lucifen_navel_rebuild(text: &[u8], translated: &[u8]) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut new_data = Vec::with_capacity(text.len() + translated.len() + 1);
    if let Some(pos) = find_subslice(text, b"$&") {
        new_data.extend_from_slice(&text[..pos + 2]);
    }
    new_data.extend_from_slice(translated);
    if text.last() == Some(&b'$') {
        new_data.push(b'$');
    }
    new_data.truncate(text.len());
    new_data.push(0);
    new_data
}

pub(crate) fn lucifen_choice_rebuild(translated: &[u8], capacity: usize) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut new_data = translated.to_vec();
    new_data.truncate(capacity);
    new_data.push(0);
    new_data
}

pub(crate) fn lucifen_count_trailing_zeros(address: usize, limit: usize) -> usize {
    let mut count = 0usize;
    while count < limit {
        match crate::engine::safe_read::u8(address.wrapping_add(count)) {
            Some(0) => count += 1,
            _ => break,
        }
    }
    if count == limit { 0 } else { count }
}

pub(crate) fn lucifen_embed2_region(translated: &[u8], old_len: usize, capacity: usize) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut new_data = translated.to_vec();
    if new_data.len() > capacity {
        new_data.truncate(capacity);
    }
    let total_len = old_len.max(new_data.len() + 1);
    let mut region = vec![0u8; total_len];
    region[..new_data.len()].copy_from_slice(&new_data);
    region
}

pub(crate) fn lucifen_scenario_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    #[cfg(target_arch = "x86")]
    let ecx = context.ecx;
    #[cfg(target_arch = "x86_64")]
    let ecx = context.rcx;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let ecx = 0usize;

    if ecx == 0 {
        return None;
    }
    let offset = SCENARIO_OFFSET.load(Ordering::Relaxed);
    let text_base = ecx.wrapping_add(offset);

    let scenario_end_field = text_base.wrapping_add(0x1000);
    let scenario_end = crate::discovery::readable_span_from(scenario_end_field)
        .filter(|span| span.len() >= 4)
        .map(|_| read_u32_at(scenario_end_field))
        .filter(|&end| end != 0);

    let text = ltrim_scenario_text(text_base);
    if read_u8_at(text) == 0 {
        return None;
    }

    let old_data = parse_scenario_text(text, scenario_end.filter(|&end| end > text), 16 * 1024);

    let mut new_data = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end])
        .to_vec();
    if new_data.contains(&b'\n') {
        new_data = lucifen_replace_newlines(&new_data);
    }
    if new_data.is_empty() || new_data == old_data {
        return None;
    }

    let zero_len =
        if let Some(end) = scenario_end.filter(|&end| end > text && end - text > new_data.len()) {
            end - text
        } else if old_data.len() > new_data.len() {
            old_data.len()
        } else {
            new_data.len()
        };

    let region = lucifen_scenario_region(&new_data, zero_len);
    let new_end = text.checked_add(new_data.len())?;

    Some(EmbedWrite {
        ops: vec![
            EmbedOp::InPlace {
                address: text,
                bytes: region,
            },
            EmbedOp::InPlace {
                address: scenario_end_field,
                bytes: new_end.to_ne_bytes().to_vec(),
            },
        ],
    })
}

pub(crate) fn lucifen_navel_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let arg1 = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    if arg1 == 0 {
        return None;
    }
    let text = read_cstr_bounded(arg1, 16 * 1024);
    if text.is_empty() {
        return None;
    }
    let bytes = lucifen_navel_rebuild(&text, translated);
    Some(EmbedWrite::in_place(arg1, bytes))
}

pub(crate) fn lucifen_choice_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let text = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    if text == 0 {
        return None;
    }
    let origin = read_cstr_bounded(text, 16 * 1024);
    if origin.is_empty() {
        return None;
    }
    let bytes = lucifen_choice_rebuild(translated, origin.len());
    Some(EmbedWrite::in_place(text, bytes))
}

pub(crate) fn embed_lucifen2_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let text = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    if text == 0 {
        return None;
    }
    let old_data = read_cstr_bounded(text, 16 * 1024);
    if old_data.is_empty() {
        return None;
    }
    let zero_count = lucifen_count_trailing_zeros(text.wrapping_add(old_data.len()), 1500);
    if zero_count == 0 {
        return None;
    }
    let capacity = zero_count + old_data.len() - 1;
    let region = lucifen_embed2_region(translated, old_data.len(), capacity);
    Some(EmbedWrite::in_place(text, region))
}

impl HookConfig {
    pub fn lucifen_gdi() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Lucifen",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(16 * 1024),
                indirect: Indirection::Direct,
                length_offset: Some(LengthOffset::new(3).unwrap_or(NonZeroI16::MIN)),
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn lucifen2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Lucifen2",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn embed_lucifen() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedLucifen",
            hook_type: HookType::EMBED_ABLE | HookType::EMBED_DYNA_SJIS | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(lucifen_scenario_text_fun),
            line_separator: &[],
        }
    }

    pub fn lucifen_embed_navel() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "LucifenEmbed",
            hook_type: HookType::EMBED_ABLE | HookType::EMBED_DYNA_SJIS | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(navel_text_fun),
            line_separator: &[],
        }
    }

    pub fn lucifen_choice() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "lucifen_choice",
            hook_type: HookType::EMBED_ABLE | HookType::EMBED_DYNA_SJIS | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(lucifen_choice_text_fun),
            line_separator: &[],
        }
    }

    pub fn embed_lucifen2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Embedlucifen2",
            hook_type: HookType::EMBED_ABLE | HookType::EMBED_DYNA_SJIS | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(lucifen11_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LucifenAdapter;

impl LucifenAdapter {
    pub const fn name(self) -> &'static str {
        "Lucifen"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("*.lpk")
    }

    pub const fn required_exports(&self) -> &'static [(&'static str, &'static str)] {
        &[
            (GDI_MODULE, GETTEXTEXTENT_SYMBOL),
            (GDI_MODULE, GETGLYPHOUTLINE_SYMBOL),
        ]
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("*.lpk").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_full(input, None)
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        exports: Option<&dyn ExportInput>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();

        if let Some(target) = exports.and_then(|exp| {
            exp.exports().iter().find(|e| {
                e.module.eq_ignore_ascii_case(GDI_MODULE) && e.symbol == GETTEXTEXTENT_SYMBOL
            })
        }) {
            candidates.push(HookCandidate {
                address: target.address,
                config: HookConfig::lucifen_gdi(),
            });
        }

        if let Some(target) = exports.and_then(|exp| {
            exp.exports().iter().find(|e| {
                e.module.eq_ignore_ascii_case(GDI_MODULE) && e.symbol == GETGLYPHOUTLINE_SYMBOL
            })
        }) {
            for range in input.ranges().iter().filter(|r| r.executable) {
                if let Some(call_addr) = find_caller_address(
                    (range, input.readable_main_ranges()),
                    Architecture::X86,
                    target.address,
                    0xec8b55,
                    0x100,
                    0,
                ) {
                    candidates.push(HookCandidate {
                        address: call_addr,
                        config: HookConfig::lucifen2(),
                    });
                }
            }
        }

        let b1 = match self.scenario_hook(input) {
            Some(candidate) => {
                candidates.push(candidate);
                true
            }
            None => match self.attach_navel(input) {
                Some(candidate) => {
                    candidates.push(candidate);
                    true
                }
                None => false,
            },
        };

        if b1 {
            candidates.extend(self.choice_hook(input));
            candidates.extend(self.attach11(input));
        }

        DiscoveryResult::from_candidates(candidates)
    }

    fn scenario_hook(self, input: &dyn ScanInput) -> Option<HookCandidate> {
        let pat = BytePattern::must_parse(SCENARIO_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let base = match range.base.checked_add(offset) {
                    Some(base) => base,
                    None => continue,
                };
                let scenario_bytes = range
                    .bytes
                    .get(offset + SCENARIO_OFFSET_AT..offset + SCENARIO_OFFSET_AT + 4)?;
                let scenario_offset = u32::from_le_bytes(scenario_bytes.try_into().ok()?);
                let name_bytes = range
                    .bytes
                    .get(offset + NAME_OFFSET_AT..offset + NAME_OFFSET_AT + 4)?;
                let name_offset = u32::from_le_bytes(name_bytes.try_into().ok()?);

                if (scenario_offset >> 16) != 0 || (name_offset >> 16) != 0 {
                    continue;
                }
                SCENARIO_OFFSET.store(scenario_offset as usize, Ordering::Relaxed);
                let fn_addr = find_enclosing_aligned_function(range, base, MAX_FUNCTION_SIZE)?;
                return Some(HookCandidate {
                    address: fn_addr,
                    config: HookConfig::embed_lucifen(),
                });
            }
        }
        None
    }

    fn attach_navel(self, input: &dyn ScanInput) -> Option<HookCandidate> {
        let pat = BytePattern::must_parse(NAVEL_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.scan(&range.bytes).into_iter().next() {
                let base = range.base.checked_add(offset)?;
                let fn_addr = find_enclosing_aligned_function(range, base, MAX_FUNCTION_SIZE)?;
                return Some(HookCandidate {
                    address: fn_addr,
                    config: HookConfig::lucifen_embed_navel(),
                });
            }
        }
        None
    }

    fn choice_hook(self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        let pat = BytePattern::must_parse(CHOICE_SIG);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::lucifen_choice(),
                    });
                }
            }
        }
        candidates
    }

    fn attach11(self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        let pat = BytePattern::must_parse(ATTACH11_SIG);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::embed_lucifen2(),
                    });
                }
            }
        }
        candidates
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/lucifen.rs"]
mod tests;
