use super::check::{CheckBy, check};
use super::config::SplitSpec;
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    CALLER_SEARCH_SIZE, MAX_FUNCTION_SIZE, MEMORY_PADDING_OFFSET, find_caller_address,
    find_enclosing_aligned_function,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::{FilterBuffer, string_replacer_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::{re_sub_ansi, re_sub_bytes};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

const XX: u8 = 0x11;

pub const EVIDENCE: &str = "*.int";

pub const CS2CONF: &str = "cs2conf.dll";

pub const TEXTMETRICS_SYMBOL: &str = "GetTextMetricsA";
pub const TEXTMETRICS_MODULE: &str = "gdi32.dll";

const CALLER_SIG: u32 = 0xff6a_cccc;

const CALLER_ADDR_OFFSET: usize = 2;

const CATSYS_CHECK: &[u8] = &[
    0x66, 0x83, 0xff, 0x20, 0x0f, 0x84, XX, XX, XX, XX, 0xb8, 0x40, 0x81, 0x00, 0x00, 0x66, 0x3b,
    0xf8,
];

const CATSYS_CHECK_WINDOW: usize = 0x100;

const CATSYS_CHECK2: &[u8] = &[
    0x6a, 0xff, 0x68, XX, XX, XX, XX, 0x64, 0xa1, 0x00, 0x00, 0x00, 0x00, 0x50, 0x81, 0xec, XX, XX,
    XX, XX, 0xa1, XX, XX, XX, XX, 0x33, 0xc4, 0x89, 0x84, 0x24, XX, XX, XX, XX, XX, XX, XX, 0xa1,
    XX, XX, XX, XX, 0x33, 0xc4, XX, 0x8d, 0x84, 0x24, XX, XX, XX, XX, 0x64, 0xa3, 0x00, 0x00, 0x00,
    0x00, 0x8b, 0xf9,
];

const CATSYS_CHECK1: &[u8] = &[
    0x66, 0x83, 0xfe, 0x20, 0x0f, 0x84, XX, XX, XX, XX, 0x66, 0x81, 0xfe, 0x40, 0x81, 0x0f, 0x84,
    XX, XX, XX, XX, 0x8b, 0x4f, 0x08,
];

const CATSYS_CHECK1_WINDOW: usize = 0x700;

const CATSYS_CHECK3: &[u8] = &[
    0x6a, 0xff, 0x68, XX, XX, XX, XX, 0x64, 0xa1, 0x00, 0x00, 0x00, 0x00, 0x50, 0x64, 0x89, 0x25,
    0x00, 0x00, 0x00, 0x00, 0x81, 0xec, XX, XX, XX, XX, 0xa1, XX, XX, XX, XX, 0x55, 0x56, 0x89,
    0x84, 0x24, XX, XX, XX, XX, 0x57, 0x8b, 0xf1, 0x8d, 0x44, 0x24, XX, 0x50, 0x8d, 0x4c, 0x24, XX,
    0x51, 0x8b, XX, 0xe8, XX, XX, XX, XX, 0x8b, XX, 0x24, XX, XX, XX, XX, 0x66, 0x3b, 0x6e, 0x14,
    0x8b, XX, 0x24, XX, XX, XX, XX,
];

const CS2_SIGNATURE: &[u8] = &[
    0x66, 0x83, 0xfb, 0x20, 0x0f, 0x84, XX, XX, XX, XX, 0xb9, 0x40, 0x81, 0x00, 0x00, 0x66, 0x3b,
    0xd9, 0x75, XX, 0xe9, XX, XX, XX, XX, 0x66, 0x83, 0xfb, 0x20, 0x0f, 0x84, XX, XX, XX, XX, 0xb9,
    0x00, 0x30, 0x00, 0x00, 0x66, 0x3b, 0xd9, 0x0f, 0x84, XX, XX, XX, XX,
];

const CS2_CHAR_SLOT: usize = 2;

const CS2_WIDECHAR_SLOT: usize = 8;

const SCENARIO_SIGNATURE: &[u8] = &[
    0xe8, XX, XX, XX, XX, 0xbe, XX, XX, XX, XX, 0x8b, 0xc8, 0x2b, 0xf0,
];

const SCENARIO_ADDR_OFFSET: usize = 5;

const SCENARIO_MAX_TEXT: usize = 4096;

const SCENARIO_GROUP_ID_OFFSET: usize = 0x20;

const SCENARIO_SELF_SLOT: usize = 2;

const SCENARIO_MAX_NAME_SIZE: usize = 0x10;

const SCENARIO_MAX_NAME_CHARS: usize = SCENARIO_MAX_NAME_SIZE / 2;

const ROLE_SCENARIO: usize = 1;
const ROLE_NAME: usize = 2;
const ROLE_OTHER: usize = 3;

static SCENARIO_MINIMUM_GROUP_ID: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(usize::MAX);

const CATSYSTEM2_NEW_SIGNATURE: &[u8] = &[
    0x38, 0x08, 0x0f, 0x84, XX, XX, XX, XX, 0x66, 0x66, 0x0f, 0x1f, 0x84, 0x00, XX, XX, XX, XX,
    0x4f, 0xc7, 0x85, XX, XX, XX, XX, XX, XX, XX, XX, 0x33, 0xf6, 0xc7, 0x85, XX, XX, XX, XX, XX,
    XX, XX, XX, 0x85, 0xff,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("CatSystem signature is a non-empty pattern")
}

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}

fn find_in_window(range: &ScanRange, addr: usize, window: usize, signature: &[u8]) -> bool {
    let Some(start) = addr.checked_sub(range.base) else {
        return false;
    };
    if start >= range.bytes.len() {
        return false;
    }
    let end = start.saturating_add(window).min(range.bytes.len());
    pattern(signature).find(&range.bytes[start..end]).is_some()
}

fn matches_at(range: &ScanRange, address: usize, signature: &[u8]) -> bool {
    let Some(start) = address.checked_sub(range.base) else {
        return false;
    };
    let Some(end) = start.checked_add(signature.len()) else {
        return false;
    };
    if end > range.bytes.len() {
        return false;
    }
    pattern(signature).matches(&range.bytes[start..end])
}

fn old_gen_config(range: &ScanRange, addr: usize, address: usize) -> HookConfig {
    if find_in_window(range, addr, CATSYS_CHECK_WINDOW, CATSYS_CHECK) {
        HookConfig::catsystem2_edx_stack()
    } else if matches_at(range, address, CATSYS_CHECK2) {
        HookConfig::catsystem2_ecx()
    } else if find_in_window(range, addr, CATSYS_CHECK1_WINDOW, CATSYS_CHECK1) {
        HookConfig::catsystem2_stack1()
    } else if matches_at(range, address, CATSYS_CHECK3) {
        HookConfig::catsystem2_stack1_ecx()
    } else {
        HookConfig::catsystem2_stack_edx()
    }
}

pub fn catsystem2new_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let bytes = re_sub_bytes(buffer.as_bytes(), r"\[(.+?)/.+?\]", "$1");
    buffer.assign_bytes(&bytes);
    string_replacer_bytes(buffer, b"\\@", b"");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScenarioCodec {
    ShiftJis,
    Utf8,
}

impl ScenarioCodec {
    fn ascii_view(self, text: &[u8]) -> std::borrow::Cow<'_, [u8]> {
        match self {
            Self::ShiftJis => crate::stringutils::mask_shiftjis_trail_bytes(text).into(),
            Self::Utf8 => text.into(),
        }
    }

    pub fn of(hook_type: HookType) -> Self {
        if hook_type.contains(HookType::CODEC_UTF8) {
            Self::Utf8
        } else {
            Self::ShiftJis
        }
    }

    fn full_width_space(self) -> &'static [u8] {
        match self {
            Self::ShiftJis => b"\x81\x40",
            Self::Utf8 => "　".as_bytes(),
        }
    }

    fn other_text(self) -> &'static [u8] {
        match self {
            Self::ShiftJis => b"\x91\x49\x91\xf0\x8e\x88",
            Self::Utf8 => "選択肢".as_bytes(),
        }
    }

    fn name_puncts(self) -> &'static [&'static [u8]] {
        match self {
            Self::ShiftJis => SCENARIO_NAME_PUNCTS_SJIS,
            Self::Utf8 => SCENARIO_NAME_PUNCTS_UTF8,
        }
    }

    fn question_mark(self) -> &'static [u8] {
        match self {
            Self::ShiftJis => b"\x81\x48",
            Self::Utf8 => "？".as_bytes(),
        }
    }

    fn fits_in_a_name(self, text: &[u8]) -> bool {
        match self {
            Self::ShiftJis => text.len() < SCENARIO_MAX_NAME_SIZE,
            Self::Utf8 => match std::str::from_utf8(text) {
                Ok(text) => text.chars().count() < SCENARIO_MAX_NAME_CHARS,
                Err(_) => text.len() < SCENARIO_MAX_NAME_SIZE,
            },
        }
    }
}

fn scenario_ltrim(text: &[u8], codec: ScenarioCodec) -> usize {
    let space = codec.full_width_space();
    let mut cursor = 0usize;
    let mut last = usize::MAX;
    while cursor < text.len() && cursor != last {
        last = cursor;
        if text.get(cursor) == Some(&0x20) {
            cursor += 1;
        }
        if text[cursor.min(text.len())..].starts_with(space) {
            cursor += space.len();
        }
        cursor = skip_control_sequence(text, cursor);
    }
    while matches!(text.get(cursor), Some(&byte) if byte > 0 && byte < 0x80 && byte != b'[') {
        cursor += 1;
    }
    cursor
}

fn skip_control_sequence(text: &[u8], mut cursor: usize) -> usize {
    if text.get(cursor) == Some(&b'\\') {
        cursor += 1;
        while matches!(text.get(cursor), Some(byte) if byte.is_ascii_lowercase() || *byte == b'@') {
            cursor += 1;
        }
    }
    cursor
}

fn scenario_rtrim(text: &[u8]) -> usize {
    let mut size = text.len();
    while size >= 2 && text[size - 2] == b'\\' && text[size - 1] <= 127 {
        size -= 2;
    }
    size
}

const SCENARIO_NAME_PUNCTS_SJIS: &[&[u8]] = &[
    b"\x81\x41",
    b"\x81\x43",
    b"\x81\x42",
    b"\x81\x49",
    b"\x81\x63",
    b"\x81\x64",
    b"\x81\x75",
    b"\x81\x76",
    b"\x81\x77",
    b"\x81\x78",
    b"\x81\x6d",
    b"\x81\x6e",
    b"\x81\x65",
    b"\x81\x66",
    b"\x81\x67",
    b"\x81\x68",
];

const SCENARIO_NAME_PUNCTS_UTF8: &[&[u8]] = &[
    "、".as_bytes(),
    "，".as_bytes(),
    "。".as_bytes(),
    "！".as_bytes(),
    "…".as_bytes(),
    "‥".as_bytes(),
    "「".as_bytes(),
    "」".as_bytes(),
    "『".as_bytes(),
    "』".as_bytes(),
    "［".as_bytes(),
    "］".as_bytes(),
    "‘".as_bytes(),
    "’".as_bytes(),
    "“".as_bytes(),
    "”".as_bytes(),
];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() <= haystack.len() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn scenario_contains_name_punct(text: &[u8], codec: ScenarioCodec) -> bool {
    if codec
        .name_puncts()
        .iter()
        .any(|punct| contains(text, punct))
    {
        return true;
    }
    let question = codec.question_mark();
    let tripled: Vec<u8> = question.repeat(3);
    contains(text, question) && !contains(text, &tripled)
}

fn scenario_guess_is_name_text(text: &[u8], codec: ScenarioCodec) -> bool {
    codec.fits_in_a_name(text) && !scenario_contains_name_punct(text, codec)
}

pub fn embed_cs2_text_fun(
    context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    use std::sync::atomic::Ordering;

    let codec = ScenarioCodec::of(hp.flags);
    let text = crate::engine::safe_read::c_string(reg_eax(context), SCENARIO_MAX_TEXT);
    if text.is_empty() || crate::filters::all_ascii_bytes(&text) {
        return;
    }

    let start = scenario_ltrim(&text, codec);
    let trimmed = &text[start.min(text.len())..];
    if trimmed.is_empty() {
        return;
    }
    let size = scenario_rtrim(&codec.ascii_view(trimmed));
    if size == 0 {
        return;
    }

    *split = Some(ROLE_OTHER);

    let mut owner = reg_ecx(context);
    if !crate::discovery::is_address_writable(owner) {
        owner = unsafe { context.read_stack_slot(SCENARIO_SELF_SLOT) }.unwrap_or(0);
    }
    let group_id = if crate::discovery::is_address_writable(owner) {
        crate::engine::safe_read::u32(owner.wrapping_add(SCENARIO_GROUP_ID_OFFSET))
            .unwrap_or(0)
            .try_into()
            .unwrap_or(usize::MAX)
    } else {
        owner
    };

    if group_id <= SCENARIO_MINIMUM_GROUP_ID.load(Ordering::Relaxed) {
        SCENARIO_MINIMUM_GROUP_ID.store(group_id, Ordering::Relaxed);
        *split = Some(if text == codec.other_text() || text[0].is_ascii_digit() {
            ROLE_OTHER
        } else if start == 0 && size == trimmed.len() && scenario_guess_is_name_text(trimmed, codec)
        {
            ROLE_NAME
        } else {
            ROLE_SCENARIO
        });
    }

    buffer.assign_bytes(&trimmed[..size]);
    string_replacer_bytes(buffer, b"\\n", b"\n");
}

pub fn embed_cs2_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let bytes = re_sub_ansi(buffer.as_bytes(), hp, r"\[(.+?)/.+?\]", Some(1));
    buffer.assign_bytes(&bytes);
}

pub(crate) fn catsystem_cs2_rebuild(translated: &[u8], suffix: &[u8], capacity: usize) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut new_data = crate::stringutils::str_replace_bytes(translated, b"\n", b"\\n");
    new_data.extend_from_slice(suffix);
    new_data.truncate(capacity);
    new_data.push(0);
    new_data
}

pub(crate) fn catsystem_cs2_embed_callback(
    config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let codec = ScenarioCodec::of(config.hook_type);
    let address = reg_eax(context);
    if address == 0 {
        return None;
    }
    let text = crate::engine::safe_read::c_string(address, SCENARIO_MAX_TEXT);
    if text.is_empty() || crate::filters::all_ascii_bytes(&text) {
        return None;
    }
    let start = scenario_ltrim(&text, codec);
    if start >= text.len() {
        return None;
    }
    let trimmed = &text[start..];
    let size = scenario_rtrim(&codec.ascii_view(trimmed));
    if size == 0 {
        return None;
    }

    let trimmed_text_address = address.checked_add(start)?;
    let suffix = &trimmed[size..];
    let capacity = trimmed.len();
    let bytes = catsystem_cs2_rebuild(translated, suffix, capacity);
    Some(EmbedWrite::in_place(trimmed_text_address, bytes))
}

fn reg_eax(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    {
        context.eax
    }
    #[cfg(target_arch = "x86_64")]
    {
        (context.rax as u32) as usize
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = context;
        0usize
    }
}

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
        let _ = context;
        0usize
    }
}

fn cs2_ansi_bytes(code: u16) -> ([u8; 2], usize) {
    if code >> 8 != 0 {
        (code.to_be_bytes(), 2)
    } else {
        ([code as u8, 0], 1)
    }
}

pub fn catsystem_cs2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(code) = (unsafe { context.read_stack_slot(CS2_CHAR_SLOT) }) else {
        return;
    };
    let code = (code & 0xffff) as u16;
    if code == 0 {
        return;
    }
    let widechar = unsafe { context.read_stack_slot(CS2_WIDECHAR_SLOT) }.is_some_and(|w| w != 0);
    if widechar {
        buffer.assign_utf16(&[code]);
        return;
    }

    let (bytes, length) = cs2_ansi_bytes(code);
    let Some(text) = crate::install::decode_ansi(0, &bytes[..length]) else {
        return;
    };
    let Some(unit) = text.encode_utf16().next() else {
        return;
    };
    buffer.assign_utf16(&[unit]);
}

impl HookConfig {
    pub fn catsystem_cs2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "catsystem",
            hook_type: HookType::USING_CHAR.union(HookType::CODEC_UTF16),
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(catsystem_cs2_text_fun),
            line_separator: &[],
        }
    }

    pub fn embed_cs2(utf8: bool) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedCS2",
            hook_type: HookType::USING_STRING
                .union(HookType::EMBED_ABLE)
                .union(HookType::NO_CONTEXT)
                .union(if utf8 {
                    HookType::CODEC_UTF8
                } else {
                    HookType::EMBED_DYNA_SJIS
                }),
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: if utf8 {
                    SourceEncoding::Utf8
                } else {
                    SourceEncoding::Ansi { codepage: 0 }
                },
                read: TextReadOptions::null_terminated(SCENARIO_MAX_TEXT),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(embed_cs2_filter),
            text_fun: Some(embed_cs2_text_fun),
            line_separator: &[],
        }
    }

    pub fn catsystem3new() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CatSystem3new",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esi),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    fn catsystem2_ansi(source: ExtractionSource, split: Option<ExtractionSource>) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CatSystem2",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source,
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: split.map(|source| SplitSpec {
                source,
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn catsystem2_edx_stack() -> Self {
        Self::catsystem2_ansi(
            ExtractionSource::Register(Register::Edx),
            Some(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
        )
    }

    pub fn catsystem2_ecx() -> Self {
        Self::catsystem2_ansi(ExtractionSource::Register(Register::Ecx), None)
    }

    pub fn catsystem2_stack1() -> Self {
        Self::catsystem2_ansi(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            None,
        )
    }

    pub fn catsystem2_stack1_ecx() -> Self {
        Self::catsystem2_ansi(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            Some(ExtractionSource::Register(Register::Ecx)),
        )
    }

    pub fn catsystem2_stack_edx() -> Self {
        Self::catsystem2_ansi(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
            Some(ExtractionSource::Register(Register::Edx)),
        )
    }

    pub fn catsystem2new() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CatSystem2new",
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF8),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(catsystem2new_filter),
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CatSystemAdapter;

impl CatSystemAdapter {
    pub const fn name(self) -> &'static str {
        "CatSystem"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file(EVIDENCE)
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
        textmetrics: Option<usize>,
        cs2conf: bool,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let b1 = self.insert_catsystem_hook(input, textmetrics, cs2conf);
        let utf8 = !matches!(b1, DiscoveryResult::Found(_));
        let primary = super::config::first_success(IntoIterator::into_iter(vec![
            Box::new(move || b1) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || self.insert_catsystem2_hook(input))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || self.insert_cs2_hook(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ]));
        super::config::run_all_strategies(IntoIterator::into_iter(vec![
            Box::new(move || primary) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || self.insert_scenario_hook(input, utf8))
                as Box<dyn FnOnce() -> DiscoveryResult>,
        ]))
    }

    fn insert_catsystem_hook(
        &self,
        input: &dyn ScanInput,
        textmetrics: Option<usize>,
        cs2conf: bool,
    ) -> DiscoveryResult {
        let Some(textmetrics) = textmetrics else {
            return DiscoveryResult::NoMatch;
        };
        for range in executable_ranges(input) {
            let Some(addr) = find_caller_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                textmetrics,
                CALLER_SIG,
                CALLER_SEARCH_SIZE,
                MEMORY_PADDING_OFFSET,
            ) else {
                continue;
            };
            let Some(address) = addr.checked_add(CALLER_ADDR_OFFSET) else {
                continue;
            };
            if cs2conf {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::catsystem3new(),
                }]);
            }

            let config = old_gen_config(range, addr, address);
            return DiscoveryResult::Found(vec![HookCandidate { address, config }]);
        }
        DiscoveryResult::NoMatch
    }

    fn insert_catsystem2_hook(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(CATSYSTEM2_NEW_SIGNATURE);
        for range in executable_ranges(input) {
            let window = range.bytes.len().min(X64_MAX_REL_ADDR);
            let Some(offset) = signature.find(&range.bytes[..window]) else {
                continue;
            };
            let Some(address) = range.base.checked_add(offset) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::catsystem2new(),
            }]);
        }
        DiscoveryResult::NoMatch
    }

    fn insert_cs2_hook(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(CS2_SIGNATURE);
        for range in executable_ranges(input) {
            let Some(offset) = signature.find(&range.bytes) else {
                continue;
            };
            let Some(match_address) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(address) =
                find_enclosing_aligned_function(range, match_address, MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::catsystem_cs2(),
            }]);
        }
        DiscoveryResult::NoMatch
    }

    fn insert_scenario_hook(&self, input: &dyn ScanInput, utf8: bool) -> DiscoveryResult {
        let signature = pattern(SCENARIO_SIGNATURE);
        for range in executable_ranges(input) {
            let Some(offset) = signature.find(&range.bytes) else {
                continue;
            };
            let Some(address) = range
                .base
                .checked_add(offset)
                .and_then(|matched| matched.checked_add(SCENARIO_ADDR_OFFSET))
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::embed_cs2(utf8),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/catsystem.rs"]
mod tests;
