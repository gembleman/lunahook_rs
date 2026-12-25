use super::check::{FileEvidence, check_file_all, check_file_any};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_call_address, find_enclosing_aligned_function,
    find_push_imm32_in_range, reverse_find_in_range,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_ansi;
use crate::text::TextReadOptions;

const SIG_N2: &str = "8B 56 68 8A 04 3A 8D 0C 3A 33 DB 3C 40";

const N2_OFFSET: usize = 9;

const ATV: &str = "40 76";

const SIG_B4: &str = "8b 45 ?? 3b d0 0f 84 ?? ?? ?? ?? 83 78 14 0f 8b 48 10 76 02 8b 00";

const B4_OFFSET: usize = 3;

const SIG_A3: &str = "72 02 8b 00 50 8d 8d 00 fc ff ff 68 00 04 00 00 51 e8 ?? ?? ?? ??";

const A3_OFFSET: usize = 17;

const SIG_NE_XAS_1: &str = "83 7E 18 10 72 05 8B 76 04 EB 03 83 C6 04 56 E8 ?? ?? ?? ??";

const NE_XAS_1_BACK: usize = 0x40;

pub const GLYPH_A_MODULE: &str = "gdi32.dll";
pub const GLYPH_A_SYMBOL: &str = "GetGlyphOutlineA";

const TEXT_UNION_INLINE: usize = 16;

fn read_u8(range: &ScanRange, addr: usize) -> Option<u8> {
    let idx = addr.checked_sub(range.base)?;
    range.bytes.get(idx).copied()
}

fn read_u32(addr: usize) -> u32 {
    crate::engine::safe_read::u32(addr).unwrap_or(0)
}

fn read_mem(addr: usize, len: usize) -> Vec<u8> {
    if addr == 0 || len == 0 {
        return Vec::new();
    }
    crate::engine::safe_read::bytes(addr, len.min(16 * 1024)).unwrap_or_default()
}

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

fn read_text_union_a(tu: usize) -> Vec<u8> {
    if tu == 0 {
        return Vec::new();
    }
    let capacity = read_u32(tu + 0x18) as usize;
    let size = read_u32(tu + 0x10) as usize;

    let text_addr = if capacity < TEXT_UNION_INLINE {
        tu
    } else {
        read_u32(tu) as usize
    };
    read_mem(text_addr, size)
}

pub fn nexas1_text(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let ecx = context.ecx as u32;
    #[cfg(target_arch = "x86_64")]
    let ecx = context.rcx as u32;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let ecx = 0u32;

    let v1 = ecx as usize;
    if v1 == 0 {
        return;
    }
    let v9 = if (read_u32(v1 + 288) as usize) < 0x10 {
        v1 + 268
    } else {
        read_u32(v1 + 268) as usize
    };
    if v9 == 0 {
        return;
    }
    buffer.assign_bytes(&read_cstr(v9, 16 * 1024));
}

pub fn nexas4_text(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let tu = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    buffer.assign_bytes(&read_text_union_a(tu));
}

pub fn nexas5_text(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let eax = context.eax as u32;
    #[cfg(target_arch = "x86_64")]
    let eax = context.rax as u32;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let eax = 0u32;

    buffer.assign_bytes(&read_text_union_a(eax as usize));
}

pub fn nexas2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes().first() == Some(&b'@') {
        buffer.clear();
    }
}

pub fn nexas4_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let s = buffer.as_bytes();
    if !s.starts_with(b"@") {
        return;
    }
    if s.starts_with(b"@v") {
        let bytes = re_sub_ansi(s, hp, "@([_v][a-zA-Z0-9]+)+", None);
        buffer.assign_bytes(&bytes);
    } else {
        buffer.clear();
    }
}

pub fn nexas3_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let mut s = re_sub_ansi(buffer.as_bytes(), hp, r"@r(.*?)@(.*?)@", Some(1));
    s = re_sub_ansi(&s, hp, r"@v\d{8}", None);
    buffer.assign_bytes(&s);
    string_filter_bytes(buffer, b"@k");
    string_filter_bytes(buffer, b"@g");
    string_filter_bytes(buffer, b"@d");
}

pub fn nexas5_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let mut s = re_sub_ansi(buffer.as_bytes(), hp, r"@\*name@\d+@(.*?)@\*@", Some(1));
    s = re_sub_ansi(&s, hp, "@([_v][a-zA-Z0-9]+)+", None);
    s = re_sub_ansi(&s, hp, r"@t\d{4}", None);
    s = re_sub_ansi(&s, hp, r"@w\d{4}", None);
    s = re_sub_ansi(&s, hp, r"@s\d{4}", None);
    s = re_sub_ansi(&s, hp, r"@m\d{2}", None);
    s = re_sub_ansi(&s, hp, r"@f\d{2}", None);
    s = re_sub_ansi(&s, hp, r"@h[_\d\w]+", None);
    s = re_sub_ansi(&s, hp, r"@r(.*?)@(.*?)@", Some(1));
    buffer.assign_bytes(&s);
    string_filter_bytes(buffer, b"@n");
    string_filter_bytes(buffer, b"@e");
    string_filter_bytes(buffer, b"@k");
    string_filter_bytes(buffer, b"@p");
}

const ANSI_READ: TextReadOptions = TextReadOptions::null_terminated(16 * 1024);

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
    pub fn nexas2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NeXAS2",
            hook_type: HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: ANSI_READ,
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(nexas2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn nexas4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NeXAS4",
            hook_type: HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0)))),
            split: None,
            filter: Some(nexas4_filter),
            text_fun: Some(nexas4_text),
            line_separator: &[b'@' as u16, b'n' as u16],
        }
    }

    pub fn nexas5() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NeXAS5",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8 | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: SourceEncoding::Utf8,
                read: ANSI_READ,
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(nexas5_filter),
            text_fun: Some(nexas5_text),
            line_separator: &[],
        }
    }

    pub fn nexas1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NeXAS_1",
            hook_type: HookType::empty(),
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0)))),
            split: None,
            filter: None,
            text_fun: Some(nexas1_text),
            line_separator: &[],
        }
    }

    pub fn nexas3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NeXAS3",
            hook_type: HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Register(Register::Eax)),
            split: None,
            filter: Some(nexas3_filter),
            text_fun: None,
            line_separator: &[b'@' as u16, b'n' as u16],
        }
    }

    pub fn nexas_call() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NeXAS",
            hook_type: HookType::CODEC_ANSI_BE | HookType::NO_CONTEXT,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NeXASAdapter;

impl NeXASAdapter {
    pub const fn name(self) -> &'static str {
        "NeXAS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check_file_all(input, &[FileEvidence::parse("*.pac")])
            && check_file_any(
                input,
                &[
                    FileEvidence::parse("Thumbnail.pac"),
                    FileEvidence::parse("Thumbnail5.pac"),
                ],
            )
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_export(input, None)
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        glyph_a: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let group_sig = || {
            super::config::first_success(vec![
                Box::new(|| n2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                Box::new(|| n3(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                Box::new(|| b4(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            ])
        };

        let group_a = || {
            super::config::first_success(vec![
                Box::new(|| glyph_a_part1(input, glyph_a)) as Box<dyn FnOnce() -> DiscoveryResult>,
                Box::new(|| a3(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                Box::new(|| glyph_a_call(input, glyph_a)) as Box<dyn FnOnce() -> DiscoveryResult>,
            ])
        };

        super::config::run_all_strategies(vec![
            Box::new(group_sig) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(group_a) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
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

fn first_call_site(
    input: &dyn ScanInput,
    arch: Architecture,
    func_addr: usize,
) -> Option<(usize, &ScanRange)> {
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(addr) =
            find_call_address((range, input.readable_main_ranges()), arch, func_addr, 0, 0)
        {
            return Some((addr, range));
        }
    }
    None
}

fn found(address: usize, config: HookConfig) -> DiscoveryResult {
    DiscoveryResult::Found(vec![HookCandidate { address, config }])
}

fn n2(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match(input, SIG_N2) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(hook_addr) = addr.checked_add(N2_OFFSET) else {
        return DiscoveryResult::NoMatch;
    };
    found(hook_addr, HookConfig::nexas2())
}

fn n3(input: &dyn ScanInput) -> DiscoveryResult {
    let pat_v = BytePattern::must_parse(ATV);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(first) = pat_v.find(&range.bytes) else {
            continue;
        };

        let Some(second_rel) = pat_v.find(&range.bytes[first + 1..]) else {
            continue;
        };
        let text_addr = range.base + first + 1 + second_rel;
        let end = range.base.checked_add(range.bytes.len()).unwrap_or(0);
        let Some(push_site) = find_push_imm32_in_range(range, text_addr, range.base, end) else {
            continue;
        };
        let Some(func) = find_enclosing_aligned_function(range, push_site, MAX_FUNCTION_SIZE)
        else {
            continue;
        };

        if read_u8(range, func) == Some(0x10) {
            continue;
        }
        return found(func, HookConfig::nexas4());
    }
    DiscoveryResult::NoMatch
}

fn b4(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match(input, SIG_B4) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(hook_addr) = addr.checked_add(B4_OFFSET) else {
        return DiscoveryResult::NoMatch;
    };
    found(hook_addr, HookConfig::nexas5())
}

fn glyph_a_part1(input: &dyn ScanInput, glyph_a: Option<usize>) -> DiscoveryResult {
    let Some(glyph_a) = glyph_a else {
        return DiscoveryResult::NoMatch;
    };
    let Some((call_site, range)) = first_call_site(input, Architecture::X86, glyph_a) else {
        return DiscoveryResult::NoMatch;
    };
    let pat = BytePattern::must_parse(SIG_NE_XAS_1);
    let Some(sig_addr) = reverse_find_in_range(&pat, range, call_site, NE_XAS_1_BACK) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = find_enclosing_aligned_function(range, sig_addr, MAX_FUNCTION_SIZE) else {
        return DiscoveryResult::NoMatch;
    };
    found(func, HookConfig::nexas1())
}

fn a3(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match(input, SIG_A3) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(hook_addr) = addr.checked_add(A3_OFFSET) else {
        return DiscoveryResult::NoMatch;
    };
    found(hook_addr, HookConfig::nexas3())
}

fn glyph_a_call(input: &dyn ScanInput, glyph_a: Option<usize>) -> DiscoveryResult {
    let Some(glyph_a) = glyph_a else {
        return DiscoveryResult::NoMatch;
    };
    let Some((call_site, _range)) = first_call_site(input, Architecture::X86, glyph_a) else {
        return DiscoveryResult::NoMatch;
    };
    found(call_site, HookConfig::nexas_call())
}

#[cfg(test)]
#[path = "../../tests/unit/engine/nexas.rs"]
mod tests;
