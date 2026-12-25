use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_enclosing_aligned_function_strict,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::{
    FilterBuffer, char_filter_bytes, new_line_char_to_space_a, string_char_replacer_bytes,
    string_filter_between_bytes, string_filter_bytes,
};
use crate::ithsys::lead_byte_table;
use crate::params::{HookParam, HookType};
use crate::stringutils::{re_sub_bytes, re_sub_utf16};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};
use std::sync::atomic::{AtomicUsize, Ordering};

pub const FIVEPB_EVIDENCE: &[&str] = &["data\\*.cpk", "*.cpk", "*.mpk", "USRDIR\\*.mpk"];

pub const FIVEPB2_EVIDENCE: &str = "windata/script_body.bin";

pub const GDI_MODULE: &str = "gdi32.dll";
pub const EXTTEXT_SYMBOL: &str = "GetTextExtentPoint32A";

const HOOK1_SIG: &str = "cc cc 8b 15 ?? ?? ?? ?? 8a 0a 33 c0 84 c9";
const HOOK1_OFFSET: usize = 8;

const HOOK2_SIG: &str = "8a 10 84 d2 74 11";

const HOOK3_SIG: &str = "55 8b ec 56 ff 75 0c 8b f1 ff 75 08 8d 46 08 50 e8";

const HOOK4_NAME_SIG: &str = "55 8b ec 51 53 8b 5d 08 85 db 0f 84 ?? ?? ?? ?? 8b 4d 0c 8d 53 ?? 56 57 83 cf ff 33 f6 8d 49 00 3b 4a f8 74 ?? 85 ff 79 ??";

const HOOK4_TEXT_SIG: &str = "55 8b ec b8 14 10 00 00 e8 ?? ?? ?? ?? a1 ?? ?? ?? ?? 33 c5 89 45 fc 56 8b 75 08 8d 85 ?? ?? ?? ?? 57 68 ff 0f 00 00 6a 00 50 8b f9 c6 85 ?? ?? ?? ?? 00 e8 ?? ?? ?? ??";

const HOOKEX_SIG: &str = "0f b6 c2 35 c5 9d 1c 81";
const HOOKEX_START: &str = "55 8b ec 83 e4";
const HOOKEX_WINDOW: usize = 0x40;

const STUFF2_SIG: &str = "0f ?? ?? ?? ?? ?? b9 ?? ?? ?? ?? 8d 85 ?? ?? ?? ?? 8a 10 3a 11 75 1a 84 d2 74 12 8a 50 01 3a 51 01 75 0e 83 c0 02 83 c1 02 84 d2 75 e4 33 c0 eb 05 1b c0 83 d8 ff ?? ?? 0f 84 ?? ?? ?? ??";
const STUFF2_OFFSET: usize = 0x11;

const STUFF3_SIG: &str = "cc 81 ec ?? ?? ?? ?? a1 ?? ?? ?? ?? 33 c4 89 84 24 ?? ?? ?? ?? 53 55 8b ac 24 ?? ?? ?? ?? 8b 45 2c";
const STUFF3_OFFSET: usize = 1;

const SSS3: &[u8] = b"%s%s%s\0";
const STUFF4_SIG: &str = "8a 11 88 14 08 41 84 d2 75 f6";
const STUFF4_WINDOW: usize = 0x400;
const STUFF4_FUNC_RANGE: usize = 0x180;

const KALEIDO_SIG: &str = "ff 75 d4 e8 ?? ?? ?? ?? 83 c4 0c 8a c3 8b 4d f4 64 89 0d ?? ?? ?? ?? 59";
const KALEIDO_OFFSET: usize = 23;

const FIVEBP1_SIG: &str = "8d 45 f4 64 a3 00 00 00 00 8b f1 8a 46 2c 8b 55 08 84 c0 74 04 32 c0";

const FIVEBP_SIGS: &[&str] = &[
    "81 fe f0 00 00 00",
    "81 fe f8 00 00 00",
    "81 fe fc 00 00 00",
    "81 fe fe 00 00 00",
    "81 fe 80 00 00 00",
    "81 fe e0 00 00 00",
];

const FIVEBP2_SIG: &str = "0f b7 04 72 46 89 85 ?? ?? ?? ?? 0f b7 c0 83 c0 f6 83 f8 52 0f 87";

fn read_x86_reg_u32(context: &crate::context::HookContext, register: Register) -> u32 {
    (context.stack as usize)
        .checked_add_signed(register.reg_offset() as isize)
        .and_then(crate::engine::safe_read::u32)
        .unwrap_or(0)
}

fn read_x86_stack_u32(context: &crate::context::HookContext, slot: usize) -> u32 {
    (context.stack as usize)
        .checked_add(slot.saturating_mul(4))
        .and_then(crate::engine::safe_read::u32)
        .unwrap_or(0)
}

fn read_c_string(ptr: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE)
}

fn find_windowed(range: &ScanRange, pattern: &BytePattern, max_window: usize) -> Option<usize> {
    let window = if max_window == 0 {
        range.bytes.len()
    } else {
        range.bytes.len().min(max_window)
    };
    let offset = pattern.find(&range.bytes[..window])?;
    range.base.checked_add(offset)
}

pub const fn fivepb2_garbage_ch(c: u8) -> bool {
    c == b'%' || c == b'@' || (c >= b'A' && c <= b'z')
}

pub fn special_hook_5pb2(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    static LASTTEXT: AtomicUsize = AtomicUsize::new(0);

    let text = read_x86_reg_u32(context, Register::Eax);

    if LASTTEXT.load(Ordering::Relaxed) as u32 == text {
        return;
    }
    let ptr = text as usize;
    let Some(c) = crate::engine::safe_read::u8(ptr) else {
        return;
    };
    if c == 0 {
        return;
    }
    let size = lead_byte_table(c);
    if size == 1 && fivepb2_garbage_ch(c) {
        return;
    }
    LASTTEXT.store(text as usize, Ordering::Relaxed);

    let Some(out) = crate::engine::safe_read::bytes(ptr, size as usize) else {
        return;
    };
    buffer.assign_bytes(&out);
}

pub fn special_hook_5pb3(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    const INDEX: usize = 0;

    let text_ptr = read_x86_stack_u32(context, INDEX + 1) as usize;
    if text_ptr == 0 {
        return;
    }

    let Some(first) = crate::engine::safe_read::u8(text_ptr) else {
        return;
    };
    if first == 0 {
        return;
    }

    let text = read_c_string(text_ptr);
    *split = Some(crate::engine::pipeline::FIXED_SPLIT_VALUE << INDEX);
    buffer.assign_bytes(&text);
}

pub fn fivepb3_newline_to_space(buffer: &mut FilterBuffer, _hp: &HookParam) {
    new_line_char_to_space_a(buffer);
}

pub fn fivepb4_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_char_replacer_bytes(buffer, b"#n", b' ');
    string_filter_bytes(buffer, b"#I");
}

pub fn stuff_script2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes().first() == Some(&b'-') {
        string_filter_bytes(buffer, b"-/-");
        string_filter_between_bytes(buffer, b"-", b"-");
    }
    string_char_replacer_bytes(buffer, b"_n_r", b'\n');
    string_char_replacer_bytes(buffer, b"_r", b' ');
    string_filter_bytes(buffer, b"\\n");
    string_filter_bytes(buffer, b"_n");
}

pub fn stuff_script3_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_between_bytes(buffer, b"/\x81\x79", b"\x81\x7a");
    string_filter_between_bytes(buffer, b"[", b"]");
    char_filter_bytes(buffer, b'<');
    string_filter_between_bytes(buffer, b",", b">");
    string_filter_bytes(buffer, b"_r\x81\x40");
    string_filter_bytes(buffer, b"_r");
}

pub fn kaleido_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b" \\n ");
    string_filter_bytes(buffer, b" \\n");
    string_filter_bytes(buffer, b"\\n");
    string_char_replacer_bytes(buffer, b"\xef\xbc\x9f", b'?');
    let s = buffer.as_bytes();
    let unwrapped = re_sub_bytes(s, r"#[0-9a-f]{6};(.*?)%r", "$1");
    let cleaned = re_sub_bytes(&unwrapped, r"%t\d+;", "");
    buffer.assign_bytes(&cleaned);
}

pub fn fivebp_lune_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    let names = re_sub_utf16(&units, r"\[(.*?),\d\]", "$1");
    let ruby = re_sub_utf16(&names, r"\\x%l(.*?);(.*?);(.*?);#;", "$1");
    buffer.assign_utf16(&ruby);
}

impl HookConfig {
    pub fn fivepb1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "5pb1",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn fivepb2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "5pb2",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(special_hook_5pb2),
            line_separator: &[],
        }
    }

    pub fn fivepb3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "5pb3",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(fivepb3_newline_to_space),
            text_fun: Some(special_hook_5pb3),
            line_separator: &[],
        }
    }

    pub fn fivepb4_name() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "5pb4",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn fivepb4_text() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "5pb4",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(fivepb4_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn fivepb_ex() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "5pb",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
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
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn stuff_script_engine() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "StuffScriptEngine",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(super::config::SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn stuff_script2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "StuffScript2",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(stuff_script2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn stuff_script3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "StuffScript3",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(stuff_script3_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn stuff_script4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "StuffScript4",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(stuff_script3_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn kaleido() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Kaleido",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Esi),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: Some(super::config::SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                indirect: None,
            }),
            filter: Some(kaleido_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn fivebp_1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "5bp",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    pub fn fivebp() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "5bp",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(kaleido_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn fivebp_2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "5bp",
            hook_type: HookType::USING_STRING
                .union(HookType::FULL_STRING)
                .union(HookType::CODEC_UTF16)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: Some(super::config::SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                indirect: None,
            }),
            filter: Some(fivebp_lune_filter),
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }
}

fn insert_5pb_hook1(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(HOOK1_SIG);
    for range in input.ranges() {
        if let Some(match_addr) = find_windowed(range, &pattern, 0) {
            return Some(HookCandidate {
                address: match_addr + HOOK1_OFFSET,
                config: HookConfig::fivepb1(),
            });
        }
    }
    None
}

fn insert_5pb_hook2(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(HOOK2_SIG);
    for range in input.ranges() {
        if let Some(match_addr) = find_windowed(range, &pattern, 0) {
            return Some(HookCandidate {
                address: match_addr,
                config: HookConfig::fivepb2(),
            });
        }
    }
    None
}

fn insert_5pb_hook3(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(HOOK3_SIG);
    for range in input.ranges() {
        if let Some(match_addr) = find_windowed(range, &pattern, 0) {
            return Some(HookCandidate {
                address: match_addr,
                config: HookConfig::fivepb3(),
            });
        }
    }
    None
}

fn hook4_name(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(HOOK4_NAME_SIG);
    for range in input.ranges() {
        if let Some(match_addr) = find_windowed(range, &pattern, 0) {
            return Some(HookCandidate {
                address: match_addr,
                config: HookConfig::fivepb4_name(),
            });
        }
    }
    None
}

fn hook4_text(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(HOOK4_TEXT_SIG);
    for range in input.ranges() {
        if let Some(match_addr) = find_windowed(range, &pattern, 0) {
            return Some(HookCandidate {
                address: match_addr,
                config: HookConfig::fivepb4_text(),
            });
        }
    }
    None
}

fn hook4(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let mut out = Vec::new();

    let Some(name) = hook4_name(input) else {
        return out;
    };
    out.push(name);
    if let Some(text) = hook4_text(input) {
        out.push(text);
    }
    out
}

fn insert_5pb_hook(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let mut out = Vec::new();
    if let Some(candidate) = insert_5pb_hook1(input) {
        out.push(candidate);
    }
    if let Some(candidate) = insert_5pb_hook2(input) {
        out.push(candidate);
    }
    if let Some(candidate) = insert_5pb_hook3(input) {
        out.push(candidate);
    }
    out.extend(hook4(input));
    out
}

fn insert_5pb_hookex(input: &dyn ScanInput) -> Option<HookCandidate> {
    let marker = BytePattern::must_parse(HOOKEX_SIG);
    let start = BytePattern::must_parse(HOOKEX_START);
    for range in input.ranges() {
        let Some(marker_addr) = find_windowed(range, &marker, 0) else {
            continue;
        };

        let match_addr =
            super::scan::reverse_find_in_range(&start, range, marker_addr, HOOKEX_WINDOW)?;
        return Some(HookCandidate {
            address: match_addr,
            config: HookConfig::fivepb_ex(),
        });
    }
    None
}

fn stuff_script_engine(ext_text: usize) -> HookCandidate {
    HookCandidate {
        address: ext_text,
        config: HookConfig::stuff_script_engine(),
    }
}

fn insert_stuff_script2(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(STUFF2_SIG);
    for range in input.ranges() {
        if let Some(match_addr) = find_windowed(range, &pattern, X64_MAX_REL_ADDR) {
            return Some(HookCandidate {
                address: match_addr + STUFF2_OFFSET,
                config: HookConfig::stuff_script2(),
            });
        }
    }
    None
}

fn insert_stuff_script3(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(STUFF3_SIG);
    for range in input.ranges() {
        if let Some(match_addr) = find_windowed(range, &pattern, X64_MAX_REL_ADDR) {
            return Some(HookCandidate {
                address: match_addr + STUFF3_OFFSET,
                config: HookConfig::stuff_script3(),
            });
        }
    }
    None
}

fn stuff_script4(input: &dyn ScanInput) -> Option<HookCandidate> {
    let sss = BytePattern::from_bytes_mask(SSS3, &[u8::MAX; 7]).expect("sss is 7 bytes");
    let mut a_sss = None;
    for range in input.ranges() {
        if let Some(offset) = sss.find(&range.bytes) {
            a_sss = range.base.checked_add(offset).map(|addr| (range, addr));
            break;
        }
    }
    let (_, a_sss) = a_sss?;

    let mut sites = Vec::new();
    for range in input.ranges() {
        let end = range
            .base
            .checked_add(range.bytes.len())
            .unwrap_or(range.base);
        sites.extend(super::scan::find_lea_addr_all_in_range(
            range, a_sss, range.base, end,
        ));
    }

    if sites.len() != 3 {
        return None;
    }

    if sites[1] - sites[0] > 0x40 {
        return None;
    }

    let pattern = BytePattern::must_parse(STUFF4_SIG);
    let site_range = input
        .ranges()
        .iter()
        .find(|r| r.base <= sites[0] && sites[0] < r.base + r.bytes.len())?;
    let match_addr =
        super::scan::reverse_find_in_range(&pattern, site_range, sites[0], STUFF4_WINDOW)?;
    let addr = find_enclosing_aligned_function(site_range, match_addr, STUFF4_FUNC_RANGE)?;
    Some(HookCandidate {
        address: addr,
        config: HookConfig::stuff_script4(),
    })
}

fn stuff_script_attach(input: &dyn ScanInput, ext_text: Option<usize>) -> Vec<HookCandidate> {
    let mut out = Vec::new();

    if let Some(s4) = stuff_script4(input) {
        out.push(s4);
    } else if let Some(address) = ext_text {
        out.push(stuff_script_engine(address));
    }

    if let Some(s2) = insert_stuff_script2(input) {
        out.push(s2);
    }

    if let Some(s3) = insert_stuff_script3(input) {
        out.push(s3);
    }
    out
}

fn insert_kaleido_hook(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(KALEIDO_SIG);
    for range in input.ranges() {
        if let Some(match_addr) = find_windowed(range, &pattern, X64_MAX_REL_ADDR) {
            return Some(HookCandidate {
                address: match_addr + KALEIDO_OFFSET,
                config: HookConfig::kaleido(),
            });
        }
    }
    None
}

fn fivebp_1(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(FIVEBP1_SIG);
    for range in input.ranges() {
        let Some(match_addr) = find_windowed(range, &pattern, 0) else {
            continue;
        };
        let addr = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)?;
        return Some(HookCandidate {
            address: addr,
            config: HookConfig::fivebp_1(),
        });
    }
    None
}

fn fivebp_scan(input: &dyn ScanInput) -> Option<HookCandidate> {
    let mut hits: Vec<(usize, u32)> = Vec::new();
    for sig in FIVEBP_SIGS {
        let pattern = BytePattern::must_parse(sig);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pattern.scan(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(addr) =
                    find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                if let Some(entry) = hits.iter_mut().find(|(f, _)| *f == addr) {
                    entry.1 += 1;
                } else {
                    hits.push((addr, 1));
                }
            }
        }
    }
    if hits.is_empty() {
        return None;
    }

    let mut best = hits[0];
    for &(addr, count) in &hits[1..] {
        if count > best.1 {
            best = (addr, count);
        }
    }
    if best.1 == 0 {
        return None;
    }
    Some(HookCandidate {
        address: best.0,
        config: HookConfig::fivebp(),
    })
}

fn fivebp_2(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(FIVEBP2_SIG);
    for range in input.ranges() {
        let Some(match_addr) = find_windowed(range, &pattern, 0) else {
            continue;
        };
        let addr = find_enclosing_aligned_function_strict(range, match_addr, MAX_FUNCTION_SIZE)?;
        return Some(HookCandidate {
            address: addr,
            config: HookConfig::fivebp_2(),
        });
    }
    None
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FivePb2Adapter;

impl FivePb2Adapter {
    pub const fn name(self) -> &'static str {
        "_5pb_2"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file(FIVEPB2_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        if let Some(candidate) = insert_kaleido_hook(input) {
            return DiscoveryResult::Found(vec![candidate]);
        }
        let mut candidates = Vec::new();

        if let Some(candidate) = fivebp_1(input) {
            candidates.push(candidate);
        } else if let Some(candidate) = fivebp_scan(input) {
            candidates.push(candidate);
        }

        if let Some(candidate) = fivebp_2(input) {
            candidates.push(candidate);
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(FivePb2Adapter, certain);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FivePb32Adapter;

impl FivePb32Adapter {
    pub const fn name(self) -> &'static str {
        "_5pb"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(FIVEPB_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_full(self, input: &dyn ScanInput, ext_text: Option<usize>) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = insert_5pb_hook(input);
        if let Some(candidate) = insert_5pb_hookex(input) {
            candidates.push(candidate);
        }

        candidates.extend(crate::engine::mages::mages_x86(input));
        candidates.extend(stuff_script_attach(input, ext_text));
        DiscoveryResult::from_candidates(candidates)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/fivepb_x86.rs"]
mod tests;
