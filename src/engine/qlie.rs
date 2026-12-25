use std::sync::Mutex;

use super::check::{CheckBy, check};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{find_enclosing_aligned_function, find_enclosing_function_before_dword};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::params::{HookParam, HookType};

pub const QLIE_FILE: &str = "GameData/*.pack";

pub const QLIE3_SIG: &str = "55 8b ec 83 c4 e4 53 56 57 33 d2 89 55 fc";

pub const QLIE2_SIG: &str = "55 8b ec 53 8b 5d 1c";

pub const QLIE4_SIG: &str = "55 8b ec 83 c4 e8 53 56 57 33 db 89 5d e8 89 5d f8 89 4d f0 89 55 fc 8b 45 fc e8 ?? ?? ?? ?? 33 c0 55 68 ?? ?? ?? ?? 64 ff 30 64 89 20 33 f6 8d 45 f8 33 d2 e8 ?? ?? ?? ?? 8b 45 fc 85 c0 74 ?? 8b d0 83 ea 0a 66 83 3a 02 74 ?? 8d 45 fc 8b 55 fc";

pub const QLIE_4_SIG: &str = "81 fb 80 00 00 00 ?? ?? 81 fb a0 00 00 00 ?? ?? 81 fb df 00 00 00 ?? ?? 81 fb ff 00 00 00 ?? ??";

pub const QLIE_5_SIG: &str =
    "83 ff 7f ?? ?? 81 ff a0 00 00 00 ?? ?? 81 ff df 00 00 00 ?? ?? 81 ff ff 00 00 00 ?? ??";

fn read_u16_string(ptr: usize) -> Vec<u16> {
    crate::engine::safe_read::wide_string(ptr, 4096)
}

pub fn qlie_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    let units = buffer.as_utf16();
    let s1 = crate::stringutils::re_sub_utf16(&units, r"\[rb,(.*?),(.*?)\]", "$1");
    let s2 = crate::stringutils::re_sub_utf16(&s1, r"\[(.*?)\]", "");
    buffer.assign_utf16(&s2);
}

pub fn qlie_text_fun(
    context: &HookContext,
    _hp: &crate::params::HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let esi = context.esi;
    #[cfg(target_arch = "x86_64")]
    let esi = context.rsi;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let esi = 0usize;

    if esi == 0 {
        return;
    }

    let u16_chars = read_u16_string(esi);
    if u16_chars.is_empty() {
        return;
    }

    let str_val = String::from_utf16_lossy(&u16_chars);

    if str_val.starts_with("[f,3") {
        *split = Some(2);
    } else if str_val.starts_with("[f,0") {
        *split = Some(1);
    } else if str_val.starts_with("[f,1") {
        *split = Some(0);
    } else if str_val.starts_with("[s,") {
        *split = Some(3);
    } else if str_val.starts_with("[pi,")
        || str_val.starts_with("[rp,")
        || str_val.starts_with("[rs,")
        || str_val.starts_with("[rpi,")
    {
        return;
    }

    buffer.assign_utf16(&u16_chars);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum QlieTextRole {
    Unknown = 0,
    Scenario = 1,
    Name = 2,
    Other = 3,
}

pub fn type_argument_role(t: &[u8]) -> QlieTextRole {
    if t.is_empty() {
        return QlieTextRole::Unknown;
    }

    let mut i = 0usize;
    while t.get(i).copied().unwrap_or(0) != 0 {
        if i > 0x40 {
            return QlieTextRole::Other;
        }
        let ch = t[0];
        if ch <= 32 || ch > 127 {
            return QlieTextRole::Other;
        }
        i += 1;
    }

    let lowered = crate::stringutils::stolower_bytes(t);
    let s = &lowered[..];
    let strstr = |needle: &[u8]| find_subslice_nul(s, needle).is_some();
    if strstr(b"_") {
        if strstr(b"_imo_message,") {
            return QlieTextRole::Scenario;
        }
        if strstr(b"_dialogmessage,") {
            return QlieTextRole::Other;
        }
        if strstr(b"_messagetext,") {
            return QlieTextRole::Scenario;
        }
        if strstr(b"_nametext,") {
            return QlieTextRole::Name;
        }

        if strstr(b"_message,") || strstr(b"_statetext,") || strstr(b"button,") {
            return QlieTextRole::Other;
        }
    }

    if lowered.iter().any(|c| b".[!@*\\".contains(c)) {
        return QlieTextRole::Other;
    }
    QlieTextRole::Unknown
}

fn find_subslice_nul(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

const EMBED_QLIE_CALL_SITE_SIG: &str = "3b d0 7c 02 8b c2 01 05";

const EMBED_QLIE_FUNC_SIG: u32 = 0x6aec_8b55;

const EMBED_QLIE_MAX_FUNCTION_SIZE: usize = 0x800;

const EMBED_QLIE_ALIGN_STEP: usize = 1;

const EMBED_QLIE_ARG_MAX_SIZE: usize = 64 * 1024;

const LENGTH_PREFIX_LEN: usize = 4;

const END_TAG_NONE: u8 = 0;
const END_TAG_N: u8 = 1;
const END_TAG_C: u8 = 2;

const SJIS_NAME_OPEN_BRACKET: &[u8] = b"\x81\x79";
const SJIS_NAME_CLOSE_BRACKET: &[u8] = b"\x81\x7a";

fn qlie_read_text_argument(edx: usize) -> Option<(usize, Vec<u8>)> {
    if edx == 0 {
        return None;
    }
    let size_addr = edx.checked_sub(LENGTH_PREFIX_LEN)?;
    let size = crate::engine::safe_read::u32(size_addr)? as usize;
    if size == 0 || size > EMBED_QLIE_ARG_MAX_SIZE {
        return None;
    }
    let text = crate::engine::safe_read::c_string(edx, size + 1);
    if text.len() != size {
        return None;
    }
    Some((size, text))
}

fn qlie_scenario_trim(text: &[u8]) -> Option<(usize, usize)> {
    if text.is_empty() || text[0] != b'[' {
        return Some((0, text.len()));
    }
    if all_ascii_bytes(text) {
        return None;
    }

    let mut length = text.len() as isize;

    let view = crate::stringutils::mask_shiftjis_trail_bytes(text);
    if view.last() == Some(&b']') {
        length -= 1;
        if length >= 2 && view[(length - 1) as usize] == b'n' && view[(length - 2) as usize] == b'['
        {
            length -= 2;
        }
    }

    let mut offset: isize = 0;
    let mut i: isize = 1;
    while i < length {
        if (text[i as usize] as i8) <= 0 {
            offset += i;
            length -= i - 1;
            break;
        }
        i += 1;
    }
    length -= 1;

    Some((offset.max(0) as usize, length.max(0) as usize))
}

struct QlieEmbedState {
    prefix_len: usize,
    suffix_len: usize,
    endtype: u8,
}

static QLIE_EMBED_STATE: Mutex<Option<QlieEmbedState>> = Mutex::new(None);

#[cfg(test)]
pub(crate) static QLIE_EMBED_STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

const QLIE_SKIP_FIVE_A_KANA: &[u8] = b"\x82\xa0\x82\xa0\x82\xa0\x82\xa0\x82\xa0";

const QLIE_SKIP_NAME_LABEL: &[u8] = b"\x96\xbc\x91\x4f";

pub fn qlie_embed_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let edx = context.edx;
    #[cfg(target_arch = "x86_64")]
    let edx = context.rdx;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let edx = 0usize;

    let Some((size, text)) = qlie_read_text_argument(edx) else {
        return;
    };

    let Some((mut trim_offset, mut trim_len)) = qlie_scenario_trim(&text) else {
        return;
    };
    if trim_len == 0 {
        return;
    }
    if text.get(trim_offset) == Some(&0u8) {
        return;
    }

    if find_subslice_nul(&text, QLIE_SKIP_FIVE_A_KANA).is_some() {
        return;
    }

    let Some(tail) = text.get(trim_offset..) else {
        return;
    };
    if all_ascii_bytes(tail) {
        return;
    }

    let mut role = QlieTextRole::Scenario;

    let mut endtype = END_TAG_NONE;
    if let Some(window) = text.get(trim_offset..trim_offset + trim_len) {
        if window.len() > 3 && &window[window.len() - 3..] == b"[n]" {
            endtype = END_TAG_N;
            trim_len -= 3;
        } else if window.len() > 3 && &window[window.len() - 3..] == b"[c]" {
            endtype = END_TAG_C;
            trim_len -= 3;
        }
    }

    let name_brackets_len = SJIS_NAME_OPEN_BRACKET.len() + SJIS_NAME_CLOSE_BRACKET.len();
    if trim_len > name_brackets_len
        && let Some(window) = text.get(trim_offset..trim_offset + trim_len)
        && window.starts_with(SJIS_NAME_OPEN_BRACKET)
        && window.ends_with(SJIS_NAME_CLOSE_BRACKET)
    {
        trim_offset += SJIS_NAME_OPEN_BRACKET.len();
        trim_len -= name_brackets_len;
        if role == QlieTextRole::Scenario {
            role = QlieTextRole::Name;
        }
    }

    let Some(final_text) = text.get(trim_offset..trim_offset + trim_len) else {
        return;
    };

    if final_text.len() <= QLIE_SKIP_NAME_LABEL.len()
        && *final_text == QLIE_SKIP_NAME_LABEL[..final_text.len()]
    {
        return;
    }

    *split = Some(role as usize);

    if let Ok(mut state) = QLIE_EMBED_STATE.lock() {
        *state = Some(QlieEmbedState {
            prefix_len: trim_offset,
            suffix_len: size - trim_offset - trim_len,
            endtype,
        });
    }

    buffer.assign_bytes(final_text);
}

pub fn qlie_embed_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let replaced =
        crate::stringutils::re_sub_ansi(buffer.as_bytes(), hp, r"\[rb,(.*?),.+\]", Some(1));
    buffer.assign_bytes(&replaced);
}

pub(crate) fn qlie_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    #[cfg(target_arch = "x86")]
    let edx = context.edx;
    #[cfg(target_arch = "x86_64")]
    let edx = context.rdx;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let edx = 0usize;

    let (arg_size, text) = qlie_read_text_argument(edx)?;

    let state = {
        let mut guard = QLIE_EMBED_STATE.lock().ok()?;
        guard.take()?
    };

    if state.prefix_len.checked_add(state.suffix_len)? > arg_size {
        return None;
    }
    let prefix = &text[..state.prefix_len];
    let suffix = &text[arg_size - state.suffix_len..];

    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);

    let mut body = Vec::with_capacity(prefix.len() + translated.len() + suffix.len() + 3);
    body.extend_from_slice(prefix);
    body.extend_from_slice(translated);
    body.extend_from_slice(suffix);
    match state.endtype {
        END_TAG_N => body.extend_from_slice(b"[n]"),
        END_TAG_C => body.extend_from_slice(b"[c]"),
        _ => {}
    }

    let mut buffer = Vec::with_capacity(4 + body.len() + 1);
    buffer.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buffer.extend_from_slice(&body);
    buffer.push(0);

    Some(EmbedWrite::register_at(
        Register::Edx,
        buffer,
        LENGTH_PREFIX_LEN,
    ))
}

impl HookConfig {
    pub fn qlie3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "QLIE3",
            hook_type: HookType::CODEC_UTF16 | HookType::DATA_INDIRECT | HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Esi),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Edi),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn qlie2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "QLIE2",
            hook_type: HookType::DATA_INDIRECT | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn qlie4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "qlie4",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Esi),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(qlie_filter),
            text_fun: Some(qlie_text_fun),
            line_separator: &[],
        }
    }

    pub fn qlie_4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "QLIE4",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn qlie_5() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "QLIE5",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn embed_qlie() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedQLIE",
            hook_type: HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::USING_STRING
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(qlie_embed_filter),
            text_fun: Some(qlie_embed_text_fun),
            line_separator: &[b'[' as u16, b'n' as u16, b']' as u16],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QlieAdapter;

impl QlieAdapter {
    pub const fn name(self) -> &'static str {
        "QLIE"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::File(QLIE_FILE), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();

        if let Some(candidate) = discover_embed_qlie(input) {
            candidates.push(candidate);
        }

        if let DiscoveryResult::Found(mut legacy) = discover_legacy_qlie_hooks(input) {
            candidates.append(&mut legacy);
        }

        if candidates.is_empty() {
            DiscoveryResult::NoMatch
        } else {
            DiscoveryResult::Found(candidates)
        }
    }
}

fn discover_embed_qlie(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pat = BytePattern::must_parse(EMBED_QLIE_CALL_SITE_SIG);
    for range in input.ranges() {
        if let Some(off) = pat.find(&range.bytes) {
            let match_addr = range.base + off;
            if let Some(fn_addr) = find_enclosing_function_before_dword(
                range,
                EMBED_QLIE_FUNC_SIG,
                match_addr,
                EMBED_QLIE_MAX_FUNCTION_SIZE,
                EMBED_QLIE_ALIGN_STEP,
            ) {
                return Some(HookCandidate {
                    address: fn_addr,
                    config: HookConfig::embed_qlie(),
                });
            }
        }
    }
    None
}

fn discover_legacy_qlie_hooks(input: &dyn ScanInput) -> DiscoveryResult {
    let pat3 = BytePattern::must_parse(QLIE3_SIG);
    for range in input.ranges() {
        if let Some(off) = pat3.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + off,
                config: HookConfig::qlie3(),
            }]);
        }
    }

    let pat2 = BytePattern::must_parse(QLIE2_SIG);
    for range in input.ranges() {
        if let Some(off) = pat2.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + off,
                config: HookConfig::qlie2(),
            }]);
        }
    }

    let pat4 = BytePattern::must_parse(QLIE4_SIG);
    for range in input.ranges() {
        if let Some(off) = pat4.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + off,
                config: HookConfig::qlie4(),
            }]);
        }
    }

    let pat_4 = BytePattern::must_parse(QLIE_4_SIG);
    let pat_func = BytePattern::must_parse("90 55 8b ec");
    for range in input.ranges() {
        if let Some(off) = pat_4.find(&range.bytes) {
            let rev_start = off.saturating_sub(0x100);
            let rev_slice = &range.bytes[rev_start..off];
            if let Some(rev_off) = pat_func.find(rev_slice) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + rev_start + rev_off + 1,
                    config: HookConfig::qlie_4(),
                }]);
            }
        }
    }

    let pat_5 = BytePattern::must_parse(QLIE_5_SIG);
    for range in input.ranges() {
        if let Some(off) = pat_5.find(&range.bytes) {
            let match_addr = range.base + off;
            if let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, 0x1000) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: func_addr,
                    config: HookConfig::qlie_5(),
                }]);
            }
        }
    }

    DiscoveryResult::NoMatch
}

super::impl_engine_adapter!(QlieAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/qlie.rs"]
mod tests;
