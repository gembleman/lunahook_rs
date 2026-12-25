use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};

use super::check::{FileEvidence, check_file_any};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_enclosing_aligned_function_strict,
    find_funcstart_aligned, reverse_find_in_range,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::{
    FilterBuffer, char_filter_bytes, char_replacer_bytes, new_line_char_to_space_a,
    string_char_replacer_bytes, string_filter_between_bytes, string_filter_bytes,
};
use crate::params::{HookParam, HookType};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

const SIG_LEAF: &str =
    "8b 90 ?? ?? ?? ?? 8b 84 97 ?? ?? ?? ?? 8d 58 01 8a 10 40 84 d2 75 f9 2b c3 8d 58 01";

const LEAF_EMBED_BYTES1: &str = "8b 84 97 14 08 00 00";
const LEAF_EMBED_BYTES2: &str = "8b 8c 97 14 08 00 00";

const LEAF_EMBED_OFFSET: usize = 7;

const SIG_VERYVERYOLD_1: &str =
    "e8 ?? ?? ?? ?? a3 ?? ?? ?? ?? 83 c0 28 83 c4 08 4f a3 ?? ?? ?? ?? 8d 90 00 04 00 00 0f bf c7";
const SIG_VERYVERYOLD_2: &str = "e8 ?? ?? ?? ?? 83 c4 04 a3 ?? ?? ?? 00 0f bf ce c1 e1 03 83 c0 28 0f bf 75 0c 8d 14 c9 a3 ?? ?? ?? ?? 05 00 04 00 00 01 55 f4 33 d2";
const SIG_VERYVERYOLD_3: &str = "e8 ?? ?? ?? ?? 83 c4 04 a3 ?? ?? ?? 00 0f bf ?? c1 e1 03 83 c0 28 0f bf de 8d 14 c9 a3 ?? ?? ?? ?? 05 00 04 00 00 01 55 fc 0f bf cf a3 ?? ?? ?? ?? 89 5d f4 33 d2";

pub const THFONT_RESOURCE: &[u8] = include_bytes!("thfont.tbl");
pub const KIZFONT_RESOURCE: &[u8] = include_bytes!("kizfont.tbl");
pub const SIZFONT_RESOURCE: &[u8] = include_bytes!("sizfont.tbl");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeafCharsetKind {
    Kizuato,
    Sizuku,
    Thfont,
}

impl LeafCharsetKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Kizuato => 1,
            Self::Sizuku => 2,
            Self::Thfont => 3,
        }
    }

    const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Kizuato),
            2 => Some(Self::Sizuku),
            3 => Some(Self::Thfont),
            _ => None,
        }
    }
}

static LEAF_CHARSET_KIND: AtomicU8 = AtomicU8::new(0);

fn decode_charset(bytes: &[u8]) -> Vec<u16> {
    String::from_utf8_lossy(bytes).encode_utf16().collect()
}

static THFONT: std::sync::LazyLock<Vec<u16>> =
    std::sync::LazyLock::new(|| decode_charset(THFONT_RESOURCE));
static KIZFONT: std::sync::LazyLock<Vec<u16>> =
    std::sync::LazyLock::new(|| decode_charset(KIZFONT_RESOURCE));
static SIZFONT: std::sync::LazyLock<Vec<u16>> =
    std::sync::LazyLock::new(|| decode_charset(SIZFONT_RESOURCE));

pub fn leaf_charset_kind(process_name: &str) -> Option<LeafCharsetKind> {
    let name = process_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(process_name)
        .to_ascii_lowercase();
    match name.as_str() {
        "kizuato.exe" => Some(LeafCharsetKind::Kizuato),
        "sizuku.exe" => Some(LeafCharsetKind::Sizuku),
        "lvns3.exe" => Some(LeafCharsetKind::Thfont),
        _ => None,
    }
}

fn select_leaf_charset(kind: LeafCharsetKind) {
    LEAF_CHARSET_KIND.store(kind.tag(), Ordering::Release);
}

fn selected_leaf_charset() -> Option<&'static [u16]> {
    match LeafCharsetKind::from_tag(LEAF_CHARSET_KIND.load(Ordering::Acquire))? {
        LeafCharsetKind::Kizuato => Some(KIZFONT.as_slice()),
        LeafCharsetKind::Sizuku => Some(SIZFONT.as_slice()),
        LeafCharsetKind::Thfont => Some(THFONT.as_slice()),
    }
}

pub fn leaf_veryveryold_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let code = unsafe { context.read_stack_slot(3) }.unwrap_or(0);
    let Some(table) = selected_leaf_charset() else {
        return;
    };
    if let Some(&unit) = table.get(code) {
        buffer.assign_utf16(&[unit]);
    }
}

const LEAF_ADDR_OFFSET: usize = 0x17;

const SIG_ACTIVE: &str = "56 e8 ?? ?? ?? ?? 83 c4 38 5f 5d 5b e8 ?? ?? ?? ??";

const SIG_AQUAPLUS1: &str = "cc 53 8b 5c 24 0c 55 8b 6c 24 0c 56 57 8b 7d 24 85 ff";

const SIG_AQUAPLUS2: &str = "c6 04 30 00 8b f2 8a 02 42 84 c0 75 f9";

const SIG_AQUAPLUS3: &str = "cc 80 3d ?? ?? ?? ?? 00 75 67 56 ba ?? ?? ?? ??";

const SIG_WA2SPECIAL: &str = "6a 01 6a 28 6a 20 6a 0e 6a 00 6a 0f 6a 28 6a 1c";

const SIG_TOHEARTPSE: &str = "8b 7c 24 24 85 c9 75 ?? 8b 0d ?? ?? ?? ?? 85 c9 74 ?? 81 ff 5c 81 00 00 74 ?? 81 ff 9f 84 00 00 75 ??";

const SIG_FILSNOWN: &str = "8b 45 14 3d 40 81 00 00 0f 84 ?? ?? ?? ?? 83 f8 20 0f 86 ?? ?? ?? ?? 3d d0 00 00 00 73 ?? c7 45 ?? 01 00 00 00 8b 04 85 ?? ?? ?? ?? 89 45 ?? eb ?? 3d 40 81 00 00 72 ?? 3d a0 83 00 00 73 ??";

const SIG_KIZUATO: &str = "3c a0 0f 82 ?? ?? ?? ?? 3c e0 0f 83";

const SIG_KIZUATO_SHIZUKU: &str = "80 f9 a0 0f 82 ?? ?? ?? ?? 80 f9 e0 0f 83";

const KIZUATO_SUBESP: &str = "81 ec ?? 01 00 00";

const KIZUATO_BACK_RANGE: usize = 0x500;

const KIZUATO_LINE_SPLIT: &str = r"(\\k|\\s)";

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

fn find_cstr(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let n = haystack.len();
    let rlen = needle.len();
    let mut i = 0;
    while i < n {
        if haystack[i] == 0 {
            return None;
        }
        if n - i < rlen {
            return None;
        }
        if haystack[i..i + rlen] == *needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

static LEAF_SAVE: Mutex<Vec<u8>> = Mutex::new(Vec::new());

pub fn leaf_special_hook(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let ebx = context.ebx as u32;
    #[cfg(target_arch = "x86_64")]
    let ebx = context.rbx as u32;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let ebx = 0u32;

    let text = ebx.wrapping_sub(1) as usize;

    let bytes = read_cstr(text, 4096);
    if let Ok(mut save) = LEAF_SAVE.lock() {
        *save = bytes.clone();
    }
    *split = Some(crate::engine::pipeline::FIXED_SPLIT_VALUE);
    buffer.assign_bytes(&bytes);
}

pub fn leaf_embed_hook2(
    _context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Ok(mut save) = LEAF_SAVE.lock() else {
        return;
    };
    let removed = crate::stringutils::str_replace_shiftjis(&save, b"\\k", b"");
    let replaced = crate::stringutils::re_sub_ansi(&removed, hp, r"<R(.+?)\|.+>", Some(1));
    *save = replaced.clone();
    drop(save);
    buffer.assign_bytes(&replaced);
}

pub(crate) fn leaf_embed_hook2a(
    _config: &HookConfig,
    _context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let text = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut buffer = text.to_vec();
    buffer.push(0);
    Some(EmbedWrite::register(Register::Ecx, buffer))
}

pub fn leaf_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes().contains(&b'\\') {
        string_filter_bytes(buffer, b"\\n");
        string_filter_bytes(buffer, b"\\k");
    }
}

pub fn leaf_newline_to_space(buffer: &mut FilterBuffer, _hp: &HookParam) {
    new_line_char_to_space_a(buffer);
}

pub fn aquaplus_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_replacer_bytes(buffer, b'^', b'"');

    string_char_replacer_bytes(buffer, b"\\n", b' ');

    string_filter_bytes(buffer, b"\\k");
    string_filter_bytes(buffer, b"\\p");

    if find_cstr(buffer.as_bytes(), b"<R").is_some() {
        string_filter_bytes(buffer, b"<R");
        string_filter_between_bytes(buffer, b"|", b">");
    }

    string_filter_bytes(buffer, &[b'<', b'c', 0x00]);

    char_filter_bytes(buffer, b'>');
}

const ANSI_READ: TextReadOptions = TextReadOptions::null_terminated(16 * 1024);

static KIZUATO_LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());

pub fn kizuato_text_fun(
    context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(line_number) = (unsafe { context.read_stack_slot(16) }) else {
        return;
    };
    if line_number == usize::MAX {
        return;
    }
    let Some(text_addr) = (unsafe { context.read_stack_slot(13) }) else {
        return;
    };

    let current = read_cstr(text_addr, 4096);

    let spls = crate::stringutils::re_split_bytes(&current, KIZUATO_LINE_SPLIT);

    let Some(selected) = spls.into_iter().nth(line_number) else {
        return;
    };

    let mut last = KIZUATO_LAST.lock().expect("kizuato last poisoned");
    if *last == selected {
        return;
    }
    *last = selected.clone();
    drop(last);

    let mut current = selected;
    for tag in [b"\\n".as_slice(), b"\\k".as_slice(), b"\\s".as_slice()] {
        current = crate::stringutils::str_replace_shiftjis(&current, tag, b"");
    }
    let current = crate::stringutils::re_sub_ansi(&current, hp, r"<R(.*?)\|(.*?)>", Some(1));
    let current = crate::stringutils::re_sub_bytes(&current, r"<[A-Za-z]\d*(.*?)>", "$1");
    buffer.assign_bytes(&current);
}

fn ansi_spec(source: ExtractionSource) -> ExtractionSpec {
    ExtractionSpec {
        source,
        encoding: SourceEncoding::Ansi { codepage: 0 },
        read: ANSI_READ,
        indirect: Indirection::Direct,
        length_offset: None,
        padding: 0,
    }
}

impl HookConfig {
    pub fn leaf() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Leaf",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0)))),
            split: None,
            filter: Some(leaf_filter),
            text_fun: Some(leaf_special_hook),
            line_separator: &[],
        }
    }

    pub fn embed_leaf() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedLeaf",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ansi_spec(ExtractionSource::BaseOffset(0)),
            split: None,
            filter: None,
            text_fun: Some(leaf_embed_hook2),
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    pub fn active() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "active",
            hook_type: HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Register(Register::Ecx)),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn aquaplus1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Aquaplus1",
            hook_type: HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))),
            split: None,
            filter: Some(aquaplus_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn aquaplus2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Aquaplus2",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::USING_SPLIT
                | HookType::CODEC_UTF8,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ebx),
                encoding: SourceEncoding::Utf8,
                read: ANSI_READ,
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: Some(aquaplus_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn aquaplus3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Aquaplus3",
            hook_type: HookType::CODEC_UTF8 | HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf8,
                read: ANSI_READ,
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(leaf_newline_to_space),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn wa2special() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "wa2special",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::EMBED_AFTER_NEW,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: Some(aquaplus_filter),
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    pub fn toheartpse() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "toheartpse",
            hook_type: HookType::USING_CHAR | HookType::CODEC_ANSI_BE,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn filsnown() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "filsnown",
            hook_type: HookType::USING_CHAR | HookType::CODEC_ANSI_BE,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn kizuato() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "kizuato",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0)))),
            split: None,
            filter: None,
            text_fun: Some(kizuato_text_fun),
            line_separator: &[],
        }
    }

    pub fn veryveryold(kind: LeafCharsetKind) -> Self {
        Self {
            architecture: Architecture::X86,
            name: match kind {
                LeafCharsetKind::Kizuato => "kizuato",
                LeafCharsetKind::Sizuku => "sizuku",
                LeafCharsetKind::Thfont => "toheart",
            },
            hook_type: HookType::USING_CHAR | HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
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
            text_fun: Some(leaf_veryveryold_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LeafAdapter;

impl LeafAdapter {
    pub const fn name(self) -> &'static str {
        "Leaf"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_any(
            input,
            &[
                FileEvidence::parse("*.pak"),
                FileEvidence::parse("Data\\*.pck"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_process_name(input, input.process_name().unwrap_or(""))
    }

    pub fn discover_with_process_name(
        self,
        input: &dyn ScanInput,
        process_name: &str,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut strategies: Vec<Box<dyn FnOnce() -> DiscoveryResult>> = vec![
            Box::new(|| insert_leaf_hook(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| active(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| aquaplus1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| aquaplus2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| aquaplus3(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| kizuato(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| wa2special(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| toheartpse(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| filsnown(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ];
        if let Some(kind) = leaf_charset_kind(process_name) {
            strategies.push(Box::new(move || veryveryold(input, kind)));
        }
        super::config::first_success(strategies)
    }
}

fn first_match<'a>(input: &'a dyn ScanInput, sig: &'a str) -> Option<(usize, &'a ScanRange)> {
    let pat = BytePattern::must_parse(sig);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return Some((range.base + offset, range));
        }
    }
    None
}

fn first_match_windowed<'a>(
    input: &'a dyn ScanInput,
    sig: &'a str,
) -> Option<(usize, &'a ScanRange)> {
    let pat = BytePattern::must_parse(sig);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let window = range.bytes.len().min(X64_MAX_REL_ADDR);
        if let Some(offset) = pat.find(&range.bytes[..window]) {
            return Some((range.base + offset, range));
        }
    }
    None
}

fn found(address: usize, config: HookConfig) -> DiscoveryResult {
    DiscoveryResult::Found(vec![HookCandidate { address, config }])
}

fn insert_leaf_hook(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match(input, SIG_LEAF) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(hook_addr) = addr.checked_add(LEAF_ADDR_OFFSET) else {
        return DiscoveryResult::NoMatch;
    };

    let mut candidates = vec![HookCandidate {
        address: hook_addr,
        config: HookConfig::leaf(),
    }];

    let has_bytes1 = first_match(input, LEAF_EMBED_BYTES1).is_some();
    if has_bytes1
        && let Some((addr2, _)) = first_match(input, LEAF_EMBED_BYTES2)
        && let Some(embed_addr) = addr2.checked_add(LEAF_EMBED_OFFSET)
    {
        candidates.push(HookCandidate {
            address: embed_addr,
            config: HookConfig::embed_leaf(),
        });
    }

    DiscoveryResult::Found(candidates)
}

fn active(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match_windowed(input, SIG_ACTIVE) else {
        return DiscoveryResult::NoMatch;
    };
    found(addr, HookConfig::active())
}

fn aquaplus1(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match(input, SIG_AQUAPLUS1) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(hook_addr) = addr.checked_add(1) else {
        return DiscoveryResult::NoMatch;
    };
    found(hook_addr, HookConfig::aquaplus1())
}

fn aquaplus2(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match(input, SIG_AQUAPLUS2) else {
        return DiscoveryResult::NoMatch;
    };
    found(addr, HookConfig::aquaplus2())
}

fn aquaplus3(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match(input, SIG_AQUAPLUS3) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(hook_addr) = addr.checked_add(1) else {
        return DiscoveryResult::NoMatch;
    };
    found(hook_addr, HookConfig::aquaplus3())
}

fn wa2special(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_WA2SPECIAL) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = find_enclosing_aligned_function_strict(range, addr, MAX_FUNCTION_SIZE) else {
        return DiscoveryResult::NoMatch;
    };
    found(func, HookConfig::wa2special())
}

fn toheartpse(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_TOHEARTPSE) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE) else {
        return DiscoveryResult::NoMatch;
    };
    found(func, HookConfig::toheartpse())
}

fn filsnown(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_FILSNOWN) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE) else {
        return DiscoveryResult::NoMatch;
    };
    found(func, HookConfig::filsnown())
}

fn veryveryold(input: &dyn ScanInput, kind: LeafCharsetKind) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_VERYVERYOLD_1)
        .or_else(|| first_match(input, SIG_VERYVERYOLD_2))
        .or_else(|| first_match(input, SIG_VERYVERYOLD_3))
    else {
        return DiscoveryResult::NoMatch;
    };
    let Some(function) = find_funcstart_aligned(range, addr, 0x100) else {
        return DiscoveryResult::NoMatch;
    };
    select_leaf_charset(kind);
    found(function, HookConfig::veryveryold(kind))
}

fn kizuato(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) =
        first_match(input, SIG_KIZUATO).or_else(|| first_match(input, SIG_KIZUATO_SHIZUKU))
    else {
        return DiscoveryResult::NoMatch;
    };
    let subesp = BytePattern::must_parse(KIZUATO_SUBESP);

    let Some(prologue) = reverse_find_in_range(&subesp, range, addr, KIZUATO_BACK_RANGE) else {
        return DiscoveryResult::NoMatch;
    };
    found(prologue, HookConfig::kizuato())
}

super::impl_engine_adapter!(LeafAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/leaf.rs"]
mod tests;
