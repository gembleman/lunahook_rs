use super::Architecture;
use super::ScanRange;
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_utf16};
use crate::params::{HookParam, HookType};
use crate::stringutils::{
    end_with_utf16, re_search_captures_utf16, re_sub_bytes, re_sub_utf16, start_with_utf16,
    str_replace_utf16,
};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

pub const GLYPH_W_MODULE: &str = "gdi32.dll";
pub const GLYPH_W_SYMBOL: &str = "GetGlyphOutlineW";
pub const EXTENT_MODULE: &str = "gdi32.dll";
pub const EXTENT_SYMBOL: &str = "GetTextExtentPoint32W";

pub const KIRIKIRI1_PROLOGUE: [u8; 3] = [0x55, 0x8b, 0xec];

pub const KIRIKIRI2_PROLOGUE: [u8; 3] = [0x53, 0x56, 0x57];

pub const BACK_RANGE: usize = 0x1000;

pub const FORWARD_START: usize = 0x6000;
pub const FORWARD_STOP: usize = 0x8000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Kirikiri32Candidate {
    pub address: usize,
    pub config: HookConfig,
}

pub const KAGPARSER_TJS_STRING: &[u8] =
    b"tTJSString tTJSString::operator +(const tjs_char *) const\0";
pub const LAYER_EX_DRAW_TJS_STRING: &str = "measureStringInternal";
const LAYER_EX_DRAW_CHECK: &str = "68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8b ?? ?? e8 ?? ?? ?? ??";
const KAGPARSER_VOICE_PATTERN: &str = r"@voice.*?name='(.*?)'.*?word='(.*?)'";

pub const KRKR2WCS_BYTES2: &str =
    "55 8b ec 53 56 8b 75 0c 56 e8 ?? ff ff ff 59 8b d8 33 ?? 8b 45 08";

pub const KRKR2WCS_BYTES: &str =
    "55 8b ec 33 ?? 8b 45 08 eb 04 ?? 83 c0 02 66 83 38 00 75 f6 8b ?? 5d c3";

pub const EMBED_KRKR2_BYTES: &str = "66 8b 06 66 83 f8 3b 0f ?? ?? ?? ?? ?? 66 83 f8 2a 0f";

pub const KIRIKIRI_Z2_BYTES: &str =
    "38 4b 21 0f 95 c1 33 c0 38 43 20 0f 95 c0 33 c8 33 4b 10 0f b7 43 14";
pub const KIRIKIRI_ZX_BYTES: &str =
    "8b 4d 10 66 90 8b 47 ?? 48 83 f8 04 0f 87 aa 00 00 00 ff 24 85 ?? ?? ?? ??";
pub const KRKRZ2_BYTES: &str = "3b ?? 73 18 0f 1f 80 00 00 00 00 8b 43 38 56 8b 00 ff d0 03 f0 83 c4 04 3b f7 72 ?? 8b 43 4c 8b ce 48 83 f8 04 0f 87 ?? ?? ?? ?? ff 24 85 ?? ?? ?? ??";
pub const TEXT_RENDER_BYTES: &str = "8b ?? ?? ?? 8b ?? ?? ?? ?? ?? ?? ff ?? 88 ?? ?? ?? ?? ?? ?? ?? ?? ?? 74 ?? ?? ?? ?? ?? ?? ?? ?? e8 ?? ?? ?? ?? b0 01 c3";
pub const TEXT_RENDER2_BYTES: &str =
    "83 ?? 52 0f 87 ?? ?? ?? ?? 0f b6 ?? ?? ?? ?? ?? ff 24 ?? ?? ?? ?? ??";
pub const TEXT_RENDER2_CHECK_BYTES: &str =
    "83 ?? 0f 0f 87 ?? ?? ?? ?? 0f b6 ?? ?? ?? ?? ?? ff 24 ?? ?? ?? ?? ??";
pub const TEXT_RENDER3_STRING: &[u8] = b"const tjs_char * tTJSVariant::GetString() const\0";
pub const TEXT_RENDER3_TAIL: &str =
    "68 ?? ?? ?? ?? e8 ?? ?? ?? ?? 83 c4 04 ?? ?? ?? ?? ?? ?? ff ??";
const KIRIKIRI_LINE_SEPARATOR: &[u16] = &[b'\\' as u16, b'n' as u16];
const KRKR2WCS_VOICE_PATTERN: &str = r"@voice.*?name='(.*?)'.*?word='(.*?)'";

fn filter_krkrz_text(text: &[u16]) -> Vec<u16> {
    let slash = "／".encode_utf16().collect::<Vec<_>>();
    let space = "　".encode_utf16().collect::<Vec<_>>();
    let mut out = str_replace_utf16(text, &slash, &[]);
    out = str_replace_utf16(&out, &space, &[]);
    out = re_sub_utf16(&out, r"\$r:(.*?),(.*?);", "$1");
    re_sub_utf16(&out, r"\$(.*?);", "")
}

pub fn kirikiri_zx_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    static LAST: LazyLock<Mutex<Vec<u16>>> = LazyLock::new(|| Mutex::new(Vec::new()));
    let text = buffer.as_utf16().into_owned();
    let mut last = LAST.lock().unwrap_or_else(|error| error.into_inner());
    if *last == text {
        buffer.clear();
        return;
    }
    *last = text.clone();
    buffer.assign_utf16(&filter_krkrz_text(&text));
}

pub fn krkrz2_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    static INDEX: AtomicUsize = AtomicUsize::new(0);
    if INDEX.fetch_add(1, Ordering::Relaxed).is_multiple_of(2) {
        buffer.clear();
        return;
    }
    let text = buffer.as_utf16().into_owned();
    buffer.assign_utf16(&filter_krkrz_text(&text));
}

pub fn text_render_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    static LAST: LazyLock<Mutex<Vec<u16>>> = LazyLock::new(|| Mutex::new(Vec::new()));
    let text = buffer.as_utf16().into_owned();
    let mut last = LAST.lock().unwrap_or_else(|error| error.into_inner());
    if *last == text {
        buffer.clear();
        return;
    }
    *last = text.clone();
    let mut out = re_sub_utf16(&text, r"%p.*?;%f.*?;", "");
    out = re_sub_utf16(&out, r"\[.*?\]", "");
    out = re_sub_utf16(&out, r#"\$_censorship\("(.*?)","(.*?)"\);"#, "$2");
    buffer.assign_utf16(&out);
}

pub fn embed_krkrz_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    let mut text = buffer.as_bytes().to_vec();
    if text.len() > 2000 || text.is_empty() || text.iter().all(u8::is_ascii) {
        buffer.clear();
        return;
    }
    let chat_flags = [
        "（", "）", "。", "「", "」", "『", "』", "？", "！", "、", "―",
    ];
    if !chat_flags
        .iter()
        .any(|flag| text.windows(flag.len()).any(|part| part == flag.as_bytes()))
    {
        buffer.clear();
        return;
    }
    text = re_sub_bytes(&text, r"%\d+?;", "");
    text = re_sub_bytes(&text, r"#[0-9a-fA-F]*?;", "");
    text = re_sub_bytes(&text, r"%p.*?;%f.*?;", "");
    text = re_sub_bytes(&text, r"\[.*?\]", "");
    text = re_sub_bytes(&text, r#"\$_censorship\("(.*?)","(.*?)"\);"#, "$2");
    text = re_sub_bytes(&text, r#"\$\{_censorship\("(.*?)","(.*?)"\)\}"#, "$2");
    buffer.assign_vec(text);
}

pub fn kirikiri4_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    let text = buffer.as_utf16().into_owned();
    if text.is_empty() {
        return;
    }
    let units = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let starts = |prefix: &str| start_with_utf16(&text, &units(prefix));
    let ends = |suffix: &str| end_with_utf16(&text, &units(suffix));

    let dialogue = starts("[text]") || (ends("[c]") && (starts("[>>]") || starts("[地]")));
    if !dialogue && starts("[") && ends("]") {
        buffer.clear();
        return;
    }
    if text.first() == Some(&(' ' as u16)) && text.len() <= 2 {
        buffer.clear();
        return;
    }
    if text.first() == Some(&('@' as u16)) {
        if let Some(groups) = re_search_captures_utf16(&text, KAGPARSER_VOICE_PATTERN)
            && groups.len() >= 3
        {
            let name = re_sub_utf16(&groups[1], "（.*?）", "");
            let mut out = name;
            out.extend(units("「"));
            out.extend(&groups[2]);
            out.extend(units("」"));
            buffer.assign_utf16(&out);
            return;
        }
        buffer.clear();
        return;
    }
    if text.first() == Some(&(']' as u16))
        || (starts(" : ") && ends(" : "))
        || text == units(" line offset ")
    {
        buffer.clear();
        return;
    }

    crate::filters::string_replacer_utf16(&mut *buffer, &units("[>>]"), &units("「"));
    crate::filters::string_replacer_utf16(&mut *buffer, &units("[<<]"), &units("」"));
    crate::filters::string_filter_between_utf16(&mut *buffer, &units("["), &units("]"));
    if buffer.as_utf16().len() <= 1 {
        buffer.clear();
    }
}

pub fn krkr2wcs_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    let mut text = buffer.as_utf16().into_owned();
    if text.is_empty() || all_ascii_utf16(&text) {
        buffer.clear();
        return;
    }
    let units = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let contains = |needle: &str| {
        let needle = units(needle);
        text.windows(needle.len()).any(|window| window == needle)
    };
    if contains(".ks") || contains(".tjs") || contains(".xp3") || contains("/") || contains("\\") {
        buffer.clear();
        return;
    }
    if text.first() == Some(&('@' as u16)) {
        if let Some(groups) = re_search_captures_utf16(&text, KRKR2WCS_VOICE_PATTERN)
            && groups.len() >= 3
        {
            let name = re_sub_utf16(&groups[1], "（.*?）", "");
            let mut out = name;
            out.extend(units("「"));
            out.extend(&groups[2]);
            out.extend(units("」"));
            buffer.assign_utf16(&out);
        } else {
            buffer.clear();
        }
        return;
    }
    if contains("読み込み") {
        buffer.clear();
        return;
    }
    if text.len() > 4 && text.ends_with(&units("[np]")) {
        text.truncate(text.len() - 4);
    }
    if text.len() > 4 && text.ends_with(&units("[r]")) {
        text.truncate(text.len() - 3);
    }
    text = re_sub_utf16(&text, r#"\[\ruby text="(.*?)"\]"#, "");
    text = re_sub_utf16(&text, r#"\[ruby text="(.*?)"\]"#, "");
    text = re_sub_utf16(&text, r#"\[ch text="(.*?)"\]"#, "$1");
    text = re_sub_utf16(&text, r"\[[^\[\]]*\]", "");

    if text.is_empty() || text.iter().any(|&unit| unit <= 127) {
        buffer.clear();
        return;
    }
    buffer.assign_utf16(&text);
}

pub(crate) fn krkr2wcs_embed_callback(
    config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot))) = config.extraction.source
    else {
        return None;
    };
    let ptr = unsafe { context.read_stack_slot(slot) }.unwrap_or(0);
    if ptr == 0 {
        return None;
    }
    let original = crate::engine::safe_read::wide_string(ptr, 16 * 1024);
    if original.is_empty() || original[0] == '@' as u16 {
        return None;
    }

    let mut new_units = crate::engine::willplus_x86::translated_utf16(translated);
    let np = "[np]".encode_utf16().collect::<Vec<u16>>();
    let r = "[r]".encode_utf16().collect::<Vec<u16>>();
    if original.len() > 4 && end_with_utf16(&original, &np) {
        new_units.extend_from_slice(&np);
    }
    if original.len() > 3 && end_with_utf16(&original, &r) {
        new_units.extend_from_slice(&r);
    }

    new_units.truncate(original.len());
    let bytes = crate::engine::willplus_x86::utf16_null_terminated_bytes(&new_units);
    Some(EmbedWrite::in_place(ptr, bytes))
}

struct Krkr2EmbedState {
    kind: u8,
    save_end: Vec<u16>,
}

const KRKR2_KIND_X_PREFIX: u8 = 1;
const KRKR2_KIND_QUOTE_PREFIX: u8 = 2;

static EMBED_KRKR2_STATE: Mutex<Krkr2EmbedState> = Mutex::new(Krkr2EmbedState {
    kind: 0,
    save_end: Vec::new(),
});

pub fn krkr2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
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
    let text = crate::engine::safe_read::wide_string(esi, 16 * 1024);
    if text.is_empty() || all_ascii_utf16(&text) {
        return;
    }

    let plc = "[plc]".encode_utf16().collect::<Vec<u16>>();
    if text.len() < plc.len() || !end_with_utf16(&text, &plc) {
        return;
    }

    let x_prefix = "[x]".encode_utf16().collect::<Vec<u16>>();
    let quote_prefix = "[「]".encode_utf16().collect::<Vec<u16>>();
    let kind: u8;
    let mut wstext = text;
    if start_with_utf16(&wstext, &x_prefix) {
        kind = KRKR2_KIND_X_PREFIX;
        wstext = wstext[x_prefix.len()..].to_vec();
    } else if start_with_utf16(&wstext, &quote_prefix) {
        kind = KRKR2_KIND_QUOTE_PREFIX;
        let open_escaped = "[「]".encode_utf16().collect::<Vec<u16>>();
        let close_escaped = "[」]".encode_utf16().collect::<Vec<u16>>();
        let open = "「".encode_utf16().collect::<Vec<u16>>();
        let close = "」".encode_utf16().collect::<Vec<u16>>();
        wstext = str_replace_utf16(&wstext, &open_escaped, &open);
        wstext = str_replace_utf16(&wstext, &close_escaped, &close);
    } else {
        return;
    }

    let cut = wstext.len().saturating_sub(plc.len());
    let mut inner = wstext[..cut].to_vec();
    inner = re_sub_utf16(&inner, r"\[eruby text=(.*?) str=(.*?)\]", "$2");

    let mut save_end: Vec<u16> = Vec::new();
    if inner.last() == Some(&(']' as u16))
        && let Some(pos) = inner.iter().rposition(|&unit| unit == '[' as u16)
    {
        save_end = inner[pos..].to_vec();
        inner.truncate(pos);
    }

    {
        let mut state = EMBED_KRKR2_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.kind = kind;
        state.save_end = save_end;
    }

    buffer.assign_utf16(&inner);
}

pub(crate) fn krkr2_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    #[cfg(target_arch = "x86")]
    let esi = context.esi;
    #[cfg(target_arch = "x86_64")]
    let esi = context.rsi;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let esi = 0usize;

    if esi == 0 {
        return None;
    }

    let (kind, save_end) = {
        let state = EMBED_KRKR2_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (state.kind, state.save_end.clone())
    };

    let mut new_text = crate::engine::willplus_x86::translated_utf16(translated);
    new_text.extend("[plc]".encode_utf16());

    if kind == KRKR2_KIND_QUOTE_PREFIX {
        let mut prefixed = "[x]".encode_utf16().collect::<Vec<u16>>();
        prefixed.extend_from_slice(&new_text);
        new_text = prefixed;
    } else if kind == KRKR2_KIND_X_PREFIX {
        let open = "「".encode_utf16().collect::<Vec<u16>>();
        let close = "」".encode_utf16().collect::<Vec<u16>>();
        let open_escaped = "[「]".encode_utf16().collect::<Vec<u16>>();
        let close_escaped = "[」]".encode_utf16().collect::<Vec<u16>>();
        new_text = str_replace_utf16(&new_text, &open, &open_escaped);
        new_text = str_replace_utf16(&new_text, &close, &close_escaped);
    }
    new_text.extend_from_slice(&save_end);

    let capacity = crate::engine::safe_read::wide_string(esi, 16 * 1024).len();
    new_text.truncate(capacity);

    let bytes = crate::engine::willplus_x86::utf16_null_terminated_bytes(&new_text);
    Some(EmbedWrite::in_place(esi, bytes))
}

impl HookConfig {
    pub const fn kirikiri_z2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "KiriKiriZ",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Indirect { index: 0x14 },
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Ecx),
                indirect: Some(0),
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub const fn kirikiri_z1_trigger() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "KiriKiriZ Hook",
            hook_type: HookType::HOOK_EMPTY,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub const fn kirikiri_zx() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "KiriKiriZX",
            hook_type: HookType::CODEC_UTF16.union(HookType::USING_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(kirikiri_zx_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub const fn krkrz2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "krkrz2",
            hook_type: HookType::CODEC_UTF16.union(HookType::USING_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(krkrz2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub const fn embed_krkrz() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedKrkrZ",
            hook_type: HookType::CODEC_UTF8
                .union(HookType::USING_STRING)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(embed_krkrz_filter),
            text_fun: None,
            line_separator: KIRIKIRI_LINE_SEPARATOR,
        }
    }

    pub const fn text_render(source: ExtractionSource) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TextRender",
            hook_type: HookType::CODEC_UTF16
                .union(HookType::USING_STRING)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(source, SourceEncoding::Utf16, Indirection::Direct),
            split: None,
            filter: Some(text_render_filter),
            text_fun: None,
            line_separator: KIRIKIRI_LINE_SEPARATOR,
        }
    }

    pub fn krkr2wcs(stack_slot: usize, no_context: bool) -> Self {
        let hook_type = if no_context {
            HookType::CODEC_UTF16
                | HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
        } else {
            HookType::CODEC_UTF16 | HookType::USING_STRING | HookType::EMBED_ABLE
        };
        Self {
            architecture: Architecture::X86,
            name: "Krkr2wcs",
            hook_type,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(stack_slot))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(krkr2wcs_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub const fn kagparser(name: &'static str) -> Self {
        Self {
            architecture: Architecture::X86,
            name,
            hook_type: HookType::CODEC_UTF16.union(HookType::USING_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(kirikiri4_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub const fn layer_ex_draw() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "measureStringInternal",
            hook_type: HookType::CODEC_UTF16.union(HookType::USING_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn embed_krkr2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedKrkr2",
            hook_type: HookType::EMBED_ABLE | HookType::CODEC_UTF16 | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Esi),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(krkr2_text_fun),
            line_separator: &[],
        }
    }
}

pub fn discover_kirikiri_z2(input: &dyn super::ScanInput) -> Option<Kirikiri32Candidate> {
    let pattern = BytePattern::parse(KIRIKIRI_Z2_BYTES).expect("KiriKiriZ2 signature is valid");
    for range in input.ranges().iter().filter(|range| range.executable) {
        let Some(offset) = pattern.find(&range.bytes) else {
            continue;
        };
        let Some(match_address) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(address) =
            crate::engine::scan::find_enclosing_aligned_function(range, match_address, 0x100)
        else {
            continue;
        };
        let Some(address_offset) = address.checked_sub(range.base) else {
            continue;
        };
        if range.bytes.get(address_offset) == Some(&0x55) {
            return Some(Kirikiri32Candidate {
                address,
                config: HookConfig::kirikiri_z2(),
            });
        }
    }
    None
}

fn discover_enclosing_pattern(
    input: &dyn super::ScanInput,
    signature: &str,
    back_range: usize,
    config: HookConfig,
) -> Option<Kirikiri32Candidate> {
    let pattern = BytePattern::parse(signature).ok()?;
    for range in input.ranges().iter().filter(|range| range.executable) {
        let Some(offset) = pattern.find(&range.bytes) else {
            continue;
        };
        let match_address = range.base.checked_add(offset)?;
        let address =
            crate::engine::scan::find_enclosing_aligned_function(range, match_address, back_range)?;
        return Some(Kirikiri32Candidate { address, config });
    }
    None
}

pub fn discover_kirikiri_zx(input: &dyn super::ScanInput) -> Option<Kirikiri32Candidate> {
    discover_enclosing_pattern(input, KIRIKIRI_ZX_BYTES, 0x800, HookConfig::kirikiri_zx())
}

pub fn discover_krkrz2(input: &dyn super::ScanInput) -> Option<Kirikiri32Candidate> {
    discover_enclosing_pattern(input, KRKRZ2_BYTES, 0x800, HookConfig::krkrz2())
}

pub fn discover_kirikiri_z1_trigger(
    input: &dyn super::ScanInput,
    glyph_outline_w: usize,
) -> Option<Kirikiri32Candidate> {
    for range in input.ranges().iter().filter(|range| range.executable) {
        if let Some(address) = crate::engine::scan::find_caller_address_after_int3(
            (range, input.readable_main_ranges()),
            Architecture::X86,
            glyph_outline_w,
            crate::engine::scan::CALLER_SEARCH_SIZE,
            crate::engine::scan::MEMORY_PADDING_OFFSET,
        ) {
            return Some(Kirikiri32Candidate {
                address,
                config: HookConfig::kirikiri_z1_trigger(),
            });
        }
    }
    None
}

#[cfg(windows)]
pub fn arm_kirikiri_z1_trigger(address: usize) {
    use crate::install::{DynamicHookContext, TriggerOutcome, TriggerRearmPolicy, arm_trigger};

    fn run(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
        let Some(return_address) = crate::engine::safe_read::usize(context.hook().stack as usize)
        else {
            return TriggerOutcome::Miss;
        };
        let start = return_address.saturating_sub(0x400) & !0xf;
        let Some(length) = return_address
            .checked_sub(start)
            .and_then(|size| size.checked_add(0x10))
        else {
            return TriggerOutcome::Miss;
        };
        let Some(bytes) = crate::engine::safe_read::bytes(start, length) else {
            return TriggerOutcome::Miss;
        };
        let Some(range) = ScanRange::new(start, bytes, true) else {
            return TriggerOutcome::Miss;
        };
        let Some(address) =
            crate::engine::scan::find_enclosing_aligned_function(&range, return_address, 0x400)
        else {
            return TriggerOutcome::Miss;
        };
        context.install(HookCandidate {
            address,
            config: HookConfig::kirikiri_z2(),
        });
        TriggerOutcome::Matched
    }

    arm_trigger(address, TriggerRearmPolicy::OnMissOrInstallFailure, run);
}

pub fn discover_embed_krkrz(input: &dyn super::ScanInput) -> Vec<Kirikiri32Candidate> {
    const MOV_REGS: &[u8] = &[0xc1, 0xd9, 0xe9, 0xd1, 0xf9, 0xf1];
    const LOAD_CHARS: &[u8] = &[0x06, 0x1e, 0x0e, 0x16];
    const LIMITS: &[u8] = &[0x80, 0xc2, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe];
    let mut out = Vec::new();
    for range in input.ranges().iter().filter(|range| range.executable) {
        let bytes = &range.bytes;
        let mut cursor = 0usize;
        while cursor + 2 <= bytes.len() {
            let Some(relative) = bytes[cursor..]
                .windows(2)
                .position(|window| window[0] == 0x8b && MOV_REGS.contains(&window[1]))
            else {
                break;
            };
            let address_offset = cursor + relative;
            cursor = address_offset + 1;
            let load_stop = (address_offset + 0x10).min(bytes.len());
            let Some(load_relative) = bytes[address_offset..load_stop]
                .windows(2)
                .position(|window| window[0] == 0x8a && LOAD_CHARS.contains(&window[1]))
            else {
                continue;
            };
            let mut check = address_offset + load_relative;
            let mut valid = true;
            for &limit in LIMITS {
                let stop = (check + 0x1000).min(bytes.len());
                let window = &bytes[check..stop];
                let short = window.windows(2).position(|part| part == [0x3c, limit]);
                let long = window
                    .windows(3)
                    .position(|part| part[0] == 0x80 && part[2] == limit);
                let next = match (short, long) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) | (None, Some(a)) => Some(a),
                    (None, None) => None,
                };
                let Some(next) = next else {
                    valid = false;
                    break;
                };
                check += next;
            }
            if valid {
                out.push(Kirikiri32Candidate {
                    address: range.base + address_offset,
                    config: HookConfig::embed_krkrz(),
                });
            }
        }
    }
    out
}

pub fn discover_embed_krkr2(input: &dyn super::ScanInput) -> Vec<Kirikiri32Candidate> {
    let pattern = BytePattern::parse(EMBED_KRKR2_BYTES).expect("EmbedKrkr2 signature is valid");
    let mut out = Vec::new();
    for range in input.ranges().iter().filter(|range| range.executable) {
        if let Some(offset) = pattern.find(&range.bytes)
            && let Some(address) = range.base.checked_add(offset)
        {
            out.push(Kirikiri32Candidate {
                address,
                config: HookConfig::embed_krkr2(),
            });
        }
    }
    out
}

pub fn discover_text_render(ranges: &[ScanRange]) -> Option<Kirikiri32Candidate> {
    let first = BytePattern::parse(TEXT_RENDER_BYTES).ok()?;
    for range in ranges.iter().filter(|range| range.executable) {
        if let Some(offset) = first.find(&range.bytes) {
            return Some(Kirikiri32Candidate {
                address: range.base.checked_add(offset)?,
                config: HookConfig::text_render(ExtractionSource::Register(Register::Eax)),
            });
        }
    }

    if let Some(found) = discover_text_render3(ranges) {
        return Some(found);
    }

    let second = BytePattern::parse(TEXT_RENDER2_BYTES).ok()?;
    let second_check = BytePattern::parse(TEXT_RENDER2_CHECK_BYTES).ok()?;
    for range in ranges.iter().filter(|range| range.executable) {
        let Some(offset) = second.find(&range.bytes) else {
            continue;
        };
        let check_start = offset.checked_add(second.len())?;
        let check_stop = check_start.checked_add(0x100)?.min(range.bytes.len());
        if check_start >= check_stop
            || second_check
                .find(&range.bytes[check_start..check_stop])
                .is_none()
        {
            continue;
        }
        let match_address = range.base.checked_add(offset)?;
        let address =
            crate::engine::scan::find_enclosing_aligned_function(range, match_address, 0x400)?;
        return Some(Kirikiri32Candidate {
            address,
            config: HookConfig::text_render(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(
                1,
            )))),
        });
    }
    None
}

fn discover_text_render3(ranges: &[ScanRange]) -> Option<Kirikiri32Candidate> {
    let string_pattern =
        BytePattern::from_bytes_mask(TEXT_RENDER3_STRING, &[u8::MAX; TEXT_RENDER3_STRING.len()])
            .ok()?;
    let string_address = ranges.iter().find_map(|range| {
        string_pattern
            .find(&range.bytes)
            .and_then(|offset| range.base.checked_add(offset))
    })?;

    let mut pushes = Vec::new();
    for range in ranges.iter().filter(|range| range.executable) {
        let end = range.base.checked_add(range.bytes.len())?;
        let mut from = range.base;
        while let Some(address) =
            crate::engine::scan::find_push_imm32_in_range(range, string_address, from, end)
        {
            pushes.push((range, address));
            from = address.checked_add(1)?;
        }
    }
    if pushes.len() != 3 {
        return None;
    }

    let tail = BytePattern::parse(TEXT_RENDER3_TAIL).ok()?;
    for (range, target) in pushes {
        let Some(function) = crate::engine::scan::find_enclosing_aligned_function(
            range,
            target,
            crate::engine::scan::MAX_FUNCTION_SIZE,
        ) else {
            continue;
        };
        let xref_count = ranges
            .iter()
            .filter(|range| range.executable)
            .map(|range| {
                crate::engine::scan::find_xref_reverse_checkcallop(
                    range,
                    function,
                    range.base,
                    range.base + range.bytes.len(),
                    0xe8,
                )
                .len()
            })
            .sum::<usize>();
        if xref_count != 1 {
            continue;
        }
        let offset = target.checked_sub(range.base)?;
        let end = offset.checked_add(tail.len())?;
        if end > range.bytes.len() || !tail.matches(&range.bytes[offset..end]) {
            continue;
        }
        return Some(Kirikiri32Candidate {
            address: target.checked_add(tail.len())?,
            config: HookConfig::text_render(ExtractionSource::Register(Register::Eax)),
        });
    }
    None
}

pub fn discover_kagparser(module_name: &str, ranges: &[ScanRange]) -> Option<Kirikiri32Candidate> {
    let name = if module_name.eq_ignore_ascii_case("KAGParser.dll") {
        "KAGParser.dll"
    } else if module_name.eq_ignore_ascii_case("ExtKAGParser.dll") {
        "ExtKAGParser.dll"
    } else {
        return None;
    };
    let pattern =
        BytePattern::from_bytes_mask(KAGPARSER_TJS_STRING, &[u8::MAX; KAGPARSER_TJS_STRING.len()])
            .ok()?;
    let string_address = ranges
        .iter()
        .flat_map(|range| {
            pattern
                .scan(&range.bytes)
                .into_iter()
                .map(move |offset| (range, offset))
        })
        .next()
        .and_then(|(range, offset)| range.base.checked_add(offset))?;
    let pointer = (string_address as u32).to_le_bytes();
    for range in ranges {
        if let Some(offset) = range
            .bytes
            .windows(pointer.len())
            .position(|w| w == pointer)
        {
            let reference = range.base.checked_add(offset)?;
            let address = crate::engine::scan::find_enclosing_aligned_function(
                range,
                reference,
                crate::engine::scan::MAX_FUNCTION_SIZE,
            )?;
            return Some(Kirikiri32Candidate {
                address,
                config: HookConfig::kagparser(name),
            });
        }
    }
    None
}

pub fn discover_layer_ex_draw(ranges: &[ScanRange]) -> Option<Kirikiri32Candidate> {
    const PUSH_IMM32_SIZE: usize = 5;

    let needle = LAYER_EX_DRAW_TJS_STRING
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<u8>>();
    let mask = vec![u8::MAX; needle.len()];
    let pattern = BytePattern::from_bytes_mask(&needle, &mask).ok()?;
    let string_address = ranges.iter().find_map(|range| {
        let offset = pattern.find(&range.bytes)?;
        range.base.checked_add(offset)
    })?;
    let check = BytePattern::parse(LAYER_EX_DRAW_CHECK).expect("layerExDraw check is valid");
    ranges.iter().find_map(|range| {
        let push = crate::engine::scan::find_push_imm32_in_range(
            range,
            string_address,
            range.base,
            range.base.checked_add(range.bytes.len())?,
        )?;
        let start = push.checked_sub(PUSH_IMM32_SIZE)?.checked_sub(range.base)?;
        let end = start.checked_add(check.len())?;
        if end > range.bytes.len() || !check.matches(&range.bytes[start..end]) {
            return None;
        }
        let imm = &range.bytes[start + 1..start + PUSH_IMM32_SIZE];
        let address = u32::from_le_bytes([imm[0], imm[1], imm[2], imm[3]]) as usize;
        Some(Kirikiri32Candidate {
            address,
            config: HookConfig::layer_ex_draw(),
        })
    })
}

pub fn attach_text_hooks(
    text_render: impl FnOnce() -> bool,
    kagparser: impl FnOnce() -> bool,
    layer_ex_draw: impl FnOnce() -> bool,
) -> bool {
    let ok = text_render();
    kagparser() || ok || layer_ex_draw()
}

pub fn discover_krkr2wcs(input: &dyn super::ScanInput) -> super::DiscoveryResult<HookCandidate> {
    for (signature, stack_slot, no_context) in [
        (KRKR2WCS_BYTES2, 2usize, true),
        (KRKR2WCS_BYTES, 1usize, false),
    ] {
        let pattern = BytePattern::parse(signature).expect("Krkr2wcs signature is valid");
        for range in input.ranges().iter().filter(|range| range.executable) {
            let Some(offset) = pattern.find(&range.bytes) else {
                continue;
            };
            let Some(address) = range.base.checked_add(offset) else {
                continue;
            };
            return super::DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::krkr2wcs(stack_slot, no_context),
            }]);
        }
    }
    super::DiscoveryResult::NoMatch
}

impl HookConfig {
    pub const fn kirikiri1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "KiriKiri1",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Indirect { index: 0x14 },
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Eax),
                indirect: Some(0),
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub const fn kirikiri2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "KiriKiri2",
            hook_type: HookType::CODEC_UTF16.union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ebx),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Indirect { index: -0x2 },
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Ecx),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn find_iat_call_site(
    range: &ScanRange,
    fun: usize,
    nth: u32,
    slot_reader: &dyn Fn(usize) -> Option<u32>,
) -> Option<usize> {
    if nth == 0 {
        return None;
    }
    let bytes = &range.bytes;
    let size = bytes.len();
    if size < 6 {
        return None;
    }
    let mut hits = 0u32;
    for i in 0..=size - 6 {
        if bytes[i] != 0xFF || bytes[i + 1] != 0x15 {
            continue;
        }
        let Ok(slot_bytes) = bytes[i + 2..i + 2 + 4].try_into() else {
            continue;
        };
        let slot = u32::from_le_bytes(slot_bytes) as usize;
        if let Some(module_base) = range.module_base
            && slot < module_base
        {
            continue;
        }
        if slot_reader(slot) != Some(fun as u32) {
            continue;
        }
        hits += 1;
        if hits == nth {
            return Some(range.base + i);
        }
    }
    None
}

pub fn walk_back_prologue(range: &ScanRange, from_abs: usize, sig: &[u8; 3]) -> Option<usize> {
    let bytes = &range.bytes;
    let end = range.base.checked_add(bytes.len())?;
    if from_abs > end || from_abs < range.base {
        return None;
    }
    let from_off = from_abs - range.base;
    let start_off = from_off.saturating_sub(BACK_RANGE);
    let mut j = from_off;
    while j > start_off {
        if j + 4 <= bytes.len()
            && bytes[j] == sig[0]
            && bytes[j + 1] == sig[1]
            && bytes[j + 2] == sig[2]
        {
            return Some(range.base + j);
        }
        j -= 1;
    }
    None
}

pub fn find_forward_xref_hook(range: &ScanRange, prologue: usize) -> Option<usize> {
    let bytes = &range.bytes;
    let end = range.base.checked_add(bytes.len())?;
    let start = prologue.checked_add(FORWARD_START)?;
    let stop = prologue.checked_add(FORWARD_STOP)?;
    if start >= stop || start < range.base || stop > end {
        return None;
    }
    let mut t = 0u32;
    for k in start..stop {
        let off = k - range.base;
        if bytes[off] != 0xE8 {
            continue;
        }
        if off + 5 > bytes.len() {
            break;
        }
        let rel = i32::from_le_bytes(bytes[off + 1..off + 5].try_into().ok()?);

        let target = (k as u32).wrapping_add(5).wrapping_add(rel as u32) as usize;
        if target == prologue {
            t += 1;
            if t == 2 {
                return Some(k + 0x14);
            }
        }
    }
    None
}

pub fn discover_kirikiri1(
    range: &ScanRange,
    glyph_w: usize,
    slot_reader: &dyn Fn(usize) -> Option<u32>,
) -> Option<Kirikiri32Candidate> {
    let site = find_iat_call_site(range, glyph_w, 1, slot_reader)?;
    let prologue = walk_back_prologue(range, site, &KIRIKIRI1_PROLOGUE)?;
    Some(Kirikiri32Candidate {
        address: prologue,
        config: HookConfig::kirikiri1(),
    })
}

pub fn discover_kirikiri2(
    range: &ScanRange,
    extent_w: usize,
    slot_reader: &dyn Fn(usize) -> Option<u32>,
) -> Option<Kirikiri32Candidate> {
    let site = find_iat_call_site(range, extent_w, 2, slot_reader)?;
    let prologue = walk_back_prologue(range, site, &KIRIKIRI2_PROLOGUE)?;
    let hook = find_forward_xref_hook(range, prologue)?;
    Some(Kirikiri32Candidate {
        address: hook,
        config: HookConfig::kirikiri2(),
    })
}
#[cfg(test)]
#[path = "../../tests/unit/engine/kirikiri32.rs"]
mod tests;
