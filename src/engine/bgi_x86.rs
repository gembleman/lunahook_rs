use super::check::{CheckBy, check};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_iat_call_or_mov, find_import_entry,
    find_xref_reverse_check_call_op, find_xref_reverse_checkcallop, main_module_base,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{
    FilterBuffer, chars_filter_utf16, string_filter_between_utf16, string_filter_bytes,
};
use crate::params::{HookParam, HookType};
use crate::stringutils::{end_with_bytes, re_sub_bytes};

pub const BGI_FILES: &[&str] = &["bgi.*", "sysgrp.arc"];

pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

pub const SEARCH1_SIG: &str = "0f af cb f7 e9 c1 fa 05 8b c2 c1 e8 1f 03 d0 8b fa 85 ff";

pub const BGI4_2_SIG: &str = "0F B6 01 0D 00 F0 00 00 EB ?? 0F B6 01 0D 00 EF 00 00";

pub const BGI4_1_SIG: &str = "BE E9 FD 00 00 EB ?? BE A4 03 00 00";

pub const VERYOLD_GATE_SIG: &str = "81 ?? 00 01 00 00";

pub const TAYUTAMA_SIG: &str = "0F BE C0 83 C0 FE 83 F8";

pub const SEARCH3_SIG: &str = "3C 20 7D 58 0F BE C0 83 C0 FE 83 F8 06 77 4D";

pub const SEARCH2_SIG: &str = "3C 20 7D 75 0F BE C0 83 C0 FE 83 F8 06 77 6A";

pub fn bgi7_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    chars_filter_utf16(
        buffer,
        &[0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x000A, 0x25BC],
    );
    string_filter_between_utf16(buffer, &['<' as u16], &['>' as u16]);
}

pub fn bgi_embed_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let result = re_sub_bytes(buffer.as_bytes(), r"(?i)<r.+?>(.+?)</r>", "$1");
    let result = if end_with_bytes(&result, b"\n") {
        result[..result.len() - 1].to_vec()
    } else {
        result
    };
    buffer.assign_bytes(&result);
    string_filter_bytes(buffer, b"\x04");
}

pub(crate) fn bgi_embed_callback(
    config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let index = match config.extraction.source {
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(index))) => index,
        _ => return None,
    };
    let slot_address = context.stack_slot_address(index)?;
    let origin_address = crate::engine::safe_read::usize(slot_address)?;
    if origin_address == 0 {
        return None;
    }
    let origin =
        crate::engine::safe_read::c_string(origin_address, crate::protocol::TEXT_BUFFER_SIZE);
    if origin.is_empty() {
        return None;
    }

    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut buffer = Vec::with_capacity(
        origin
            .len()
            .saturating_add(translated.len())
            .saturating_add(1),
    );
    if origin.starts_with(b"\x04") {
        buffer.push(0x04);
    }
    buffer.extend_from_slice(translated);
    if origin.ends_with(b"\n") {
        buffer.push(b'\n');
    }
    buffer.truncate(crate::protocol::TEXT_BUFFER_SIZE.saturating_sub(1));
    buffer.push(0);

    Some(EmbedWrite::memory(slot_address, buffer))
}

const ROLE_SCENARIO: usize = 1;
const ROLE_NAME: usize = 2;

const INT3_INT3: u16 = 0xcccc;
const HISTORY_RETURN_CODE: u16 = 0x7d83;
const CALL_REL32: u8 = 0xe8;
const PUSH_EBP: u8 = 0x55;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BgiHookType {
    Type1,
    Type2,
    Type3,
}

fn bgi_hook_before(
    context: &HookContext,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
    type_: BgiHookType,
    text_index: usize,
) {
    let Some(text_address) = (unsafe { context.read_stack_slot(text_index) }) else {
        return;
    };
    if text_address == 0 {
        return;
    }
    let text = crate::engine::safe_read::c_string(text_address, crate::protocol::TEXT_BUFFER_SIZE);
    if text.is_empty() {
        return;
    }

    let retaddr = unsafe { context.read_stack_slot(0) };
    let arg_flag = unsafe { context.read_stack_slot(text_index + 1) };

    match type_ {
        BgiHookType::Type3 => match arg_flag {
            Some(1) => {
                if retaddr.and_then(|addr| crate::engine::safe_read::u16(addr.wrapping_add(8)))
                    == Some(INT3_INT3)
                {
                    *split = Some(ROLE_SCENARIO);
                }
            }
            Some(0) => {
                let s10 = unsafe { context.read_stack_slot(10) };
                let s9 = unsafe { context.read_stack_slot(9) };
                let s8 = unsafe { context.read_stack_slot(8) };
                let s7 = unsafe { context.read_stack_slot(7) };
                let old_bgi2_name = s10 == Some(0x00ff_ffff) && s7 == Some(1);
                let new_bgi2_name = s10 == Some(0) && s9 == Some(0) && s8 == Some(0);
                if old_bgi2_name || new_bgi2_name {
                    *split = Some(ROLE_NAME);
                }
            }
            _ => {}
        },
        BgiHookType::Type2 => match arg_flag {
            Some(1) => {
                if retaddr.and_then(|addr| crate::engine::safe_read::u16(addr.wrapping_add(3)))
                    != Some(HISTORY_RETURN_CODE)
                {
                    *split = Some(ROLE_SCENARIO);
                }
            }
            Some(0) => {
                let s12 = unsafe { context.read_stack_slot(12) };
                let s9 = unsafe { context.read_stack_slot(9) };
                if s12 == Some(0x00ff_ffff) && s9 == Some(2) {
                    *split = Some(ROLE_NAME);
                }
            }
            _ => {}
        },
        BgiHookType::Type1 => match arg_flag {
            Some(1) => {
                *split = Some(ROLE_SCENARIO);
            }
            Some(0) => {
                let s12 = unsafe { context.read_stack_slot(12) };
                let s9 = unsafe { context.read_stack_slot(9) };
                if s12 == Some(0x00ff_ffff) && s9 == Some(1) {
                    *split = Some(ROLE_NAME);
                }
            }
            _ => {}
        },
    }

    buffer.assign_bytes(&text);
}

fn bgi_hook_before_type3_arg2(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    bgi_hook_before(context, buffer, split, BgiHookType::Type3, 2);
}

fn bgi_hook_before_type3_arg3(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    bgi_hook_before(context, buffer, split, BgiHookType::Type3, 3);
}

fn bgi_hook_before_type2_arg3(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    bgi_hook_before(context, buffer, split, BgiHookType::Type2, 3);
}

fn bgi_hook_before_type1_arg3(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    bgi_hook_before(context, buffer, split, BgiHookType::Type1, 3);
}

impl HookConfig {
    pub fn bgi1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "BGI",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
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

    pub fn bgi4_2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "BGI",
            hook_type: HookType::CODEC_UTF16
                | HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(bgi7_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn bgi4_1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "BGI4",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(bgi7_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn bgi5() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "BGI5",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn embed_bgi(text_index: usize) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedBGI",
            hook_type: HookType::USING_STRING
                | HookType::USING_SPLIT
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(text_index))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(8))),
                indirect: None,
            }),
            filter: Some(bgi_embed_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn embed_bgi_type3(text_index: usize) -> Self {
        debug_assert!(
            text_index == 2 || text_index == 3,
            "BGI Type3의 textIndex_는 원본에서 2 또는 3만 나온다(BGI.cpp:1089/1101/1105/1114)"
        );
        Self {
            text_fun: Some(if text_index == 2 {
                bgi_hook_before_type3_arg2
            } else {
                bgi_hook_before_type3_arg3
            }),
            ..Self::embed_bgi(text_index)
        }
    }

    pub fn embed_bgi_type2() -> Self {
        Self {
            text_fun: Some(bgi_hook_before_type2_arg3),
            ..Self::embed_bgi(3)
        }
    }

    pub fn embed_bgi_type1() -> Self {
        Self {
            text_fun: Some(bgi_hook_before_type1_arg3),
            ..Self::embed_bgi(3)
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Bgi32Adapter;

impl Bgi32Adapter {
    pub const fn name(self) -> &'static str {
        "BGI"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::FileAny(BGI_FILES), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_glyph_slot(input, None)
    }

    pub fn discover_with_glyph_slot(
        self,
        input: &dyn ScanInput,
        glyph: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let glyph_slot = glyph.and_then(|glyph| {
            let main_ranges = input.readable_main_ranges();
            let module_base = main_module_base(main_ranges)?;
            find_import_entry(main_ranges, module_base, glyph)
        });

        super::config::first_success(vec![
            Box::new(move || bgi4(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || bgi2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || bgi1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || veryold(input, glyph_slot)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn first_match<'a>(input: &'a dyn ScanInput, sig: &str) -> Option<(usize, &'a ScanRange)> {
    let pat = BytePattern::must_parse(sig);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return Some((range.base + offset, range));
        }
    }
    None
}

fn bgi4(input: &dyn ScanInput) -> DiscoveryResult {
    if let DiscoveryResult::Found(hooks) = bgi4_2(input) {
        return DiscoveryResult::Found(hooks);
    }
    bgi4_1(input)
}

fn bgi4_2(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((match_addr, range)) = first_match(input, BGI4_2_SIG) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
    else {
        return DiscoveryResult::NoMatch;
    };

    let mut addrs = Vec::new();
    for xref_range in input.ranges().iter().filter(|r| r.executable) {
        addrs.extend(find_xref_reverse_check_call_op(
            xref_range, func_addr, CALL_REL32,
        ));
    }
    if addrs.len() != 1 {
        return DiscoveryResult::NoMatch;
    }
    const CALL_INSTRUCTION_LEN: usize = 5;
    let Some(site) = addrs[0].checked_add(CALL_INSTRUCTION_LEN) else {
        return DiscoveryResult::NoMatch;
    };
    DiscoveryResult::Found(vec![HookCandidate {
        address: site,
        config: HookConfig::bgi4_2(),
    }])
}

fn bgi4_1(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((match_addr, range)) = first_match(input, BGI4_1_SIG) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
    else {
        return DiscoveryResult::NoMatch;
    };
    DiscoveryResult::Found(vec![HookCandidate {
        address: func_addr,
        config: HookConfig::bgi4_1(),
    }])
}

fn bgi1(input: &dyn ScanInput) -> DiscoveryResult {
    const MODULE_HEADER_SKIP: usize = 0x1000;
    const CMP_EAX_IMM32: u8 = 0x3d;
    const CMP_REG_IMM32: u8 = 0x81;
    const CMP_REG_MODRM_BASE: u8 = 0xf8;

    let Some(module_base) = main_module_base(input.readable_main_ranges()) else {
        return DiscoveryResult::NoMatch;
    };
    let skip_before = module_base.saturating_add(MODULE_HEADER_SKIP);

    for range in input.ranges() {
        let bytes = &range.bytes;
        let len = bytes.len();
        let start_abs = range.base.max(skip_before);
        let Some(mut i) = start_abs.checked_sub(range.base) else {
            continue;
        };
        if i > len {
            continue;
        }

        while i < len {
            if bytes[i] == CMP_EAX_IMM32 {
                i += 1;
                if is_imm32_0xffff(bytes, i)
                    && let Some(func_addr) =
                        find_enclosing_aligned_function(range, range.base + i, 0x40)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: func_addr,
                        config: HookConfig::bgi1(),
                    }]);
                }
            }
            if i + 1 < len
                && bytes[i] == CMP_REG_IMM32
                && (bytes[i + 1] & CMP_REG_MODRM_BASE) == CMP_REG_MODRM_BASE
            {
                i += 2;
                if is_imm32_0xffff(bytes, i)
                    && let Some(func_addr) =
                        find_enclosing_aligned_function(range, range.base + i, 0x40)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: func_addr,
                        config: HookConfig::bgi1(),
                    }]);
                }
            }
            i += 1;
        }
    }
    DiscoveryResult::NoMatch
}

fn is_imm32_0xffff(bytes: &[u8], at: usize) -> bool {
    bytes.get(at..at + 4) == Some(&[0xff, 0xff, 0x00, 0x00][..])
}

fn bgi2_search1(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((match_addr, range)) = first_match(input, SEARCH1_SIG) else {
        return DiscoveryResult::NoMatch;
    };
    const SUB_ESP_BACKTRACK: usize = 300;
    const SEH_PUSH_BACKTRACK: usize = 40;
    const SUB_ESP_IMM32: [u8; 2] = [0x81, 0xec];
    const PUSH_MINUS_ONE: [u8; 2] = [0x6a, 0xff];
    let mut curr = match_addr - range.base;
    let mut steps = 0;
    while steps < SUB_ESP_BACKTRACK && curr >= 2 {
        if range.bytes[curr] == SUB_ESP_IMM32[0] && range.bytes[curr + 1] == SUB_ESP_IMM32[1] {
            let mut seh_curr = curr;
            let mut seh_steps = 0;
            let mut target_addr = range.base + curr;
            while seh_steps < SEH_PUSH_BACKTRACK && seh_curr >= 2 {
                if range.bytes[seh_curr] == PUSH_MINUS_ONE[0]
                    && range.bytes[seh_curr + 1] == PUSH_MINUS_ONE[1]
                {
                    target_addr = range.base + seh_curr;
                    break;
                }
                seh_curr -= 1;
                seh_steps += 1;
            }
            return DiscoveryResult::Found(vec![HookCandidate {
                address: target_addr,
                config: HookConfig::embed_bgi_type1(),
            }]);
        }
        curr -= 1;
        steps += 1;
    }
    DiscoveryResult::NoMatch
}

fn bgi2_tayutama(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((match_addr, range)) = first_match(input, TAYUTAMA_SIG) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(funaddr) = find_enclosing_aligned_function(range, match_addr, 0x300) else {
        return DiscoveryResult::NoMatch;
    };
    let head = funaddr - range.base;
    if range.bytes.get(head) != Some(&PUSH_EBP) {
        return DiscoveryResult::NoMatch;
    }
    let delta = (funaddr as i64) - (match_addr as i64);

    let is_old_bgi2 = delta == -0xB1 || delta == -0xB5;
    let text_index = if is_old_bgi2 { 3 } else { 2 };
    DiscoveryResult::Found(vec![HookCandidate {
        address: funaddr,
        config: HookConfig::embed_bgi_type3(text_index),
    }])
}

fn bgi2_search3(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((match_addr, range)) = first_match(input, SEARCH3_SIG) else {
        return DiscoveryResult::NoMatch;
    };
    const SEARCH3_OFFSETS: [i64; 2] = [-0xBE, -0xB8];
    for hook_offset in SEARCH3_OFFSETS {
        let candidate_addr = match_addr as i64 + hook_offset;
        if candidate_addr < 0 {
            continue;
        }
        let candidate_addr = candidate_addr as usize;
        let Some(idx) = candidate_addr.checked_sub(range.base) else {
            continue;
        };
        if range.bytes.get(idx) == Some(&PUSH_EBP) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: candidate_addr,
                config: HookConfig::embed_bgi_type3(2),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn bgi2_search2(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((match_addr, range)) = first_match(input, SEARCH2_SIG) else {
        return DiscoveryResult::NoMatch;
    };
    const SEARCH2_HOOK_OFFSET: i64 = 0x34c80 - 0x34d31;
    let candidate_addr = match_addr as i64 + SEARCH2_HOOK_OFFSET;
    if candidate_addr < 0 {
        return DiscoveryResult::NoMatch;
    }
    let candidate_addr = candidate_addr as usize;
    let Some(idx) = candidate_addr.checked_sub(range.base) else {
        return DiscoveryResult::NoMatch;
    };
    if range.bytes.get(idx) == Some(&PUSH_EBP) {
        return DiscoveryResult::Found(vec![HookCandidate {
            address: candidate_addr,
            config: HookConfig::embed_bgi_type2(),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn bgi2(input: &dyn ScanInput) -> DiscoveryResult {
    super::config::first_success(vec![
        Box::new(move || bgi2_tayutama(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(move || bgi2_search3(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(move || bgi2_search2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(move || bgi2_search1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
    ])
}

fn veryold(input: &dyn ScanInput, glyph_slot: Option<usize>) -> DiscoveryResult {
    let Some(slot) = glyph_slot else {
        return DiscoveryResult::NoMatch;
    };
    const IAT_MOV_REG_FALLBACK: u8 = 0x11;
    const XREF_SEARCH_RADIUS: usize = 0x1000;
    const GATE_WINDOW: usize = 0x40;
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(addr) = find_iat_call_or_mov(range, slot, None)
            .or_else(|| find_iat_call_or_mov(range, slot, Some(IAT_MOV_REG_FALLBACK)))
        else {
            continue;
        };
        let Some(func) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE) else {
            continue;
        };

        let xrefs = find_xref_reverse_checkcallop(
            range,
            func,
            func.saturating_sub(XREF_SEARCH_RADIUS),
            func.wrapping_add(XREF_SEARCH_RADIUS),
            CALL_REL32,
        );
        if xrefs.len() != 1 {
            continue;
        }
        let xrefaddr = xrefs[0];
        let Some(funcstart) = find_enclosing_aligned_function(range, xrefaddr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };

        let gate = BytePattern::must_parse(VERYOLD_GATE_SIG);
        let floor = (xrefaddr - range.base).saturating_sub(GATE_WINDOW);
        let stop = xrefaddr - range.base;
        if gate.find(&range.bytes[floor..stop]).is_none() {
            continue;
        }
        return DiscoveryResult::Found(vec![HookCandidate {
            address: funcstart,
            config: HookConfig::bgi5(),
        }]);
    }
    DiscoveryResult::NoMatch
}

#[cfg(test)]
#[path = "../../tests/unit/engine/bgi_x86.rs"]
mod tests;
