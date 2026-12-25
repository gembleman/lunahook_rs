use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::text_union::text_union_set_text_ops;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_utf16_bytes, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub const SIGLUS3_SIG: &str = "8B 12 8B 4D 08 66 8B 45 10 66 89 04 4A";

const SIGLUS3_ADDR_OFFSET: i64 = 9;

const SIGLUS4_PROBE: &str = "C7 47 14 07 00 00 00 C7 47 10 00 00 00 00 66 89 0F 8B CF 50 E8";

const SIGLUS4_ADDR_OFFSET: i64 = 25;

const OTHER_HOOK_ADDR_OFFSET: i64 = 20;

const SIGLUS1_SIG: &str = "33 C0 8B F9 89 7C 24";

const SIGLUS2_TYPE1: &str = "3B D7 75 4B";
const SIGLUS2_TYPE2: &str = "81 FE 0C 30 00 00";

const SIGLUS_HOOKZ_SIG: &str = "8B 12 66 89 04 72";

const SCENARIO_PROLOGUE: &str = "55 8B EC 6A FF";
const SCENARIO_RANGE: usize = 0x500;

const H3T_SIG: &str = "81 ?? ?? 00 01 00 00 7E ?? 8B 4E 10 81 F9 00 01 00 00 72 ?? C7 46 10 00 01 00 00 83 7E 14 07 76 02 8B 36";

const H3N_SIG: &str = "8B 55 ?? 8B 0D ?? ?? ?? ?? 89 4D ?? 85 D2 0F 84 ?? ?? ?? ?? 83 7D ?? 07 8D 45 ?? 52 0F 47 45 ?? 83 C1 68 50 E8 ?? ?? ?? ??";

const H3N_EBPOFF_BYTE: usize = 26;

static H3N_EBP_OFFSET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

const ROLE_NAME: usize = 2;
const ROLE_OTHER: usize = 3;

const OTHER_HOOK_NAME_MARKS: [u32; 2] = [0x54, 0x26];

fn read_text_union_w(ptr: usize) -> Vec<u16> {
    if ptr == 0 {
        return Vec::new();
    }
    let Some(capacity) = crate::engine::safe_read::u32(ptr.wrapping_add(0x14)) else {
        return Vec::new();
    };
    let Some(size) = crate::engine::safe_read::u32(ptr.wrapping_add(0x10)) else {
        return Vec::new();
    };
    let capacity = capacity as usize;
    let size = size as usize;
    let text_ptr = if capacity < 8 {
        ptr
    } else {
        let Some(text_ptr) = crate::engine::safe_read::usize(ptr) else {
            return Vec::new();
        };
        text_ptr
    };
    if text_ptr == 0 || size == 0 {
        return Vec::new();
    }
    crate::engine::safe_read::wide_string(text_ptr, size)
}

pub fn siglus4_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let eax = reg_eax(context);

    let view = read_text_union_w(eax);
    let bytes: Vec<u8> = view.iter().flat_map(|u| u.to_le_bytes()).collect();
    if all_ascii_utf16_bytes(&bytes) {
        return;
    }
    buffer.assign_utf16(&view);

    let Some(s0) = (unsafe { context.read_stack_slot(0) }) else {
        return;
    };
    let mut value;
    if s0 <= 0xff {
        value = crate::engine::pipeline::FIXED_SPLIT_VALUE;
    } else {
        let deref = crate::engine::safe_read::u32(s0).map_or(s0, |value| value as usize);
        value = if deref == 0x54 {
            crate::engine::pipeline::FIXED_SPLIT_VALUE * 2
        } else {
            deref
        };
    }

    let extra = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    value = value.wrapping_add(extra);
    *split = Some(value);
}

pub fn siglus4_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"NLI");
}

pub fn siglus1_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let ecx = reg_ecx(context);

    let view = read_text_union_w(ecx.wrapping_add(4));
    buffer.assign_utf16(&view);
}

fn scenario_text_fun_at(source: ExtractionSource) -> crate::params::TextFun {
    match source {
        ExtractionSource::Register(Register::Ecx) => siglus1_like_ecx_text_fun,
        _ => scenario_stack1_text_fun,
    }
}

pub fn siglus1_like_ecx_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let ecx = reg_ecx(context);

    let view = read_text_union_w(ecx);
    if view.is_empty() {
        return;
    }
    buffer.assign_utf16(&view);
}

pub fn scenario_stack1_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(arg) = (unsafe { context.read_stack_slot(1) }) else {
        return;
    };

    let view = read_text_union_w(arg);
    if view.is_empty() {
        return;
    }
    buffer.assign_utf16(&view);
}

pub fn other_hook_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let Some(arg) = (unsafe { context.read_stack_slot(0) }) else {
        return;
    };

    let view = read_text_union_w(arg);
    if view.is_empty() || view.len() > 1500 {
        return;
    }

    if view[0] <= 127 {
        return;
    }
    let bytes: Vec<u8> = view.iter().flat_map(|u| u.to_le_bytes()).collect();
    if all_ascii_utf16_bytes(&bytes) {
        return;
    }

    *split = Some(ROLE_OTHER);

    let Some(mark_ptr) = (unsafe { context.read_stack_slot(3) }) else {
        return;
    };
    if mark_ptr <= 0xffff {
        return;
    }
    let Some(mark) = crate::engine::safe_read::u32(mark_ptr) else {
        return;
    };
    if OTHER_HOOK_NAME_MARKS.contains(&mark) {
        *split = Some(ROLE_NAME);
    }

    buffer.assign_utf16(&view);
}

pub fn h3n_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let ebp = reg_ebp(context);
    let ebpoff = H3N_EBP_OFFSET.load(std::sync::atomic::Ordering::Relaxed);

    let view = read_text_union_w(ebp.wrapping_sub(ebpoff));
    if view.is_empty() {
        return;
    }
    buffer.assign_utf16(&view);
}

pub fn h3t_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    siglus1_like_ecx_text_fun(context, _hp, buffer, _split)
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
        0usize
    }
}

fn reg_ebp(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    {
        context.ebp
    }
    #[cfg(target_arch = "x86_64")]
    {
        (context.rbp as u32) as usize
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        0usize
    }
}

fn siglus_text_union_embed(object_address: usize, translated: &[u8]) -> Option<EmbedWrite> {
    let ops = text_union_set_text_ops(object_address, translated, 2)?;
    Some(EmbedWrite { ops })
}

pub(crate) fn embed_siglus_embed_callback(
    config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let object_address = match config.extraction.source {
        ExtractionSource::Register(Register::Ecx) => reg_ecx(context),
        _ => unsafe { context.read_stack_slot(1) }?,
    };
    siglus_text_union_embed(object_address, translated)
}

pub(crate) fn embed_siglus2_other_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let object_address = unsafe { context.read_stack_slot(0) }?;
    siglus_text_union_embed(object_address, translated)
}

pub(crate) fn embed_siglus2_h3t_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    siglus_text_union_embed(reg_ecx(context), translated)
}

pub(crate) fn embed_siglus2_1_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let ebpoff = H3N_EBP_OFFSET.load(std::sync::atomic::Ordering::Relaxed);
    let object_address = reg_ebp(context).wrapping_sub(ebpoff);
    siglus_text_union_embed(object_address, translated)
}

impl HookConfig {
    pub fn siglus3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SiglusEngine3",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::length(1),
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

    pub fn siglus4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SiglusEngine4",
            hook_type: HookType::NO_CONTEXT | HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(siglus4_filter),
            text_fun: Some(siglus4_text_fun),
            line_separator: &[],
        }
    }

    pub fn siglus1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SiglusEngine",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(siglus1_text_fun),
            line_separator: &[],
        }
    }

    pub fn siglus2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SiglusEngine2",
            hook_type: HookType::CODEC_UTF16 | HookType::FIXING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Esi),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::length(1),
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

    pub fn siglus_hookz() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SiglusHookZ",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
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

    pub fn embed_siglus(source: ExtractionSource) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedSiglus",
            hook_type: HookType::EMBED_ABLE
                | HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::EMBED_INSERT_SPACE_AFTER_UNENCODABLE
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source,
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(scenario_text_fun_at(source)),
            line_separator: &[],
        }
    }

    pub fn embed_siglus2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedSiglus2",
            hook_type: HookType::EMBED_ABLE
                | HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::EMBED_INSERT_SPACE_AFTER_UNENCODABLE
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(super::config::StackSlot::X86(
                    super::config::X86StackSlot(0),
                )),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(other_hook_text_fun),
            line_separator: &[],
        }
    }

    pub fn h3t() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedSiglus2",
            hook_type: HookType::EMBED_ABLE
                | HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::EMBED_INSERT_SPACE_AFTER_UNENCODABLE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(h3t_text_fun),
            line_separator: &[],
        }
    }

    pub fn h3n() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedSiglus2_1",
            hook_type: HookType::EMBED_ABLE
                | HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::EMBED_INSERT_SPACE_AFTER_UNENCODABLE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ebp),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(h3n_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SiglusAdapter;

impl SiglusAdapter {
    pub const fn name(self) -> &'static str {
        "Siglus"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("SiglusEngine.exe").matches_any(input)
                || FileEvidence::parse("Gameexe.dat").matches_any(input)
                || input
                    .files()
                    .iter()
                    .any(|f| f.to_ascii_lowercase().contains("siglus"))
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let match_siglus = FileEvidence::parse("SiglusEngine.exe").matches_any(input)
            || FileEvidence::parse("Gameexe.dat").matches_any(input)
            || input
                .files()
                .iter()
                .any(|f| f.to_ascii_lowercase().contains("siglus"));

        if match_siglus {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let scenario_found = self.discover_scenario(input, &mut candidates);
        if scenario_found {
            self.discover_other_hook(input, &mut candidates);
        }

        candidates.extend(Self::insert_siglus_hook(input).candidates());
        candidates.extend(Self::insert_siglus_hook_z(input).candidates());

        let mut pair = Vec::new();
        let t_found = Self::scan_h3t(input, &mut pair);
        if t_found {
            let n_found = Self::scan_h3n(input, &mut pair);
            if n_found {
                candidates.extend(pair);
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }

    fn discover_scenario(&self, input: &dyn ScanInput, out: &mut Vec<HookCandidate>) -> bool {
        for range in input.ranges().iter().filter(|r| r.executable) {
            let pat1 = BytePattern::must_parse(SIGLUS2_TYPE1);
            let pat2 = BytePattern::must_parse(SIGLUS2_TYPE2);
            let hit1 = pat1.find(&range.bytes);
            let hit2 = if hit1.is_some() {
                None
            } else {
                pat2.find(&range.bytes)
            };
            let offset = match (hit1, hit2) {
                (Some(off), _) => Some((off, ExtractionSource::Register(Register::Ecx))),
                (None, Some(off)) => Some((
                    off,
                    ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                )),
                (None, None) => None,
            };
            let Some((offset, source)) = offset else {
                continue;
            };
            let Some(probe_addr) = range.base.checked_add(offset) else {
                continue;
            };

            let prologue = BytePattern::must_parse(SCENARIO_PROLOGUE);
            let floor = probe_addr.saturating_sub(SCENARIO_RANGE).max(range.base);
            let start_idx = floor - range.base;
            let stop_idx = (probe_addr - range.base).min(range.bytes.len());
            let Some(rel) = prologue.rfind(&range.bytes[start_idx..stop_idx]) else {
                continue;
            };
            let Some(hook_addr) = range.base.checked_add(start_idx + rel) else {
                continue;
            };
            out.push(HookCandidate {
                address: hook_addr,
                config: HookConfig::embed_siglus(source),
            });
            return true;
        }
        false
    }

    fn discover_other_hook(&self, input: &dyn ScanInput, out: &mut Vec<HookCandidate>) -> bool {
        let pat = BytePattern::must_parse(SIGLUS4_PROBE);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes)
                && let Some(addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|a| a.checked_add_signed(OTHER_HOOK_ADDR_OFFSET as isize))
            {
                out.push(HookCandidate {
                    address: addr,
                    config: HookConfig::embed_siglus2(),
                });
                return true;
            }
        }
        false
    }

    fn insert_siglus_hook(input: &dyn ScanInput) -> DiscoveryResult {
        let mut candidates = Vec::new();

        if Self::scan_siglus1(input, &mut candidates) {
            return DiscoveryResult::Found(candidates);
        }

        let _ = Self::scan_siglus2(input, &mut candidates);
        let _ = Self::scan_siglus3(input, &mut candidates);
        let _ = Self::scan_siglus4(input, &mut candidates);
        DiscoveryResult::from_candidates(candidates)
    }

    fn scan_siglus1(input: &dyn ScanInput, out: &mut Vec<HookCandidate>) -> bool {
        let pat = BytePattern::must_parse(SIGLUS1_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    continue;
                };

                let floor = match_addr.saturating_sub(0x100).max(range.base);
                let mut cur = match_addr;
                while cur > floor {
                    let idx = cur - range.base;
                    if idx + 2 <= range.bytes.len()
                        && range.bytes[idx] == 0x6a
                        && range.bytes[idx + 1] == 0xff
                    {
                        out.push(HookCandidate {
                            address: cur,
                            config: HookConfig::siglus1(),
                        });
                        return true;
                    }
                    cur -= 1;
                }
                return false;
            }
        }
        false
    }

    fn scan_siglus2(input: &dyn ScanInput, out: &mut Vec<HookCandidate>) -> bool {
        let pat1 = BytePattern::must_parse(SIGLUS2_TYPE1);
        let pat2 = BytePattern::must_parse(SIGLUS2_TYPE2);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat1.find(&range.bytes).or_else(|| pat2.find(&range.bytes))
                && let Some(addr) = range.base.checked_add(offset)
            {
                out.push(HookCandidate {
                    address: addr,
                    config: HookConfig::siglus2(),
                });
                return true;
            }
        }
        false
    }

    fn scan_siglus3(input: &dyn ScanInput, out: &mut Vec<HookCandidate>) -> bool {
        let before = out.len();
        let pat = BytePattern::must_parse(SIGLUS3_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|a| a.checked_add_signed(SIGLUS3_ADDR_OFFSET as isize))
                {
                    out.push(HookCandidate {
                        address: addr,
                        config: HookConfig::siglus3(),
                    });
                }
            }
        }
        out.len() > before
    }

    fn scan_siglus4(input: &dyn ScanInput, out: &mut Vec<HookCandidate>) -> bool {
        let before = out.len();
        let pat = BytePattern::must_parse(SIGLUS4_PROBE);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes)
                && let Some(addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|a| a.checked_add_signed(SIGLUS4_ADDR_OFFSET as isize))
            {
                out.push(HookCandidate {
                    address: addr,
                    config: HookConfig::siglus4(),
                });
            }
        }
        out.len() > before
    }

    fn insert_siglus_hook_z(input: &dyn ScanInput) -> DiscoveryResult {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIGLUS_HOOKZ_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + 2) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::siglus_hookz(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }

    fn scan_h3t(input: &dyn ScanInput, out: &mut Vec<HookCandidate>) -> bool {
        let pat = BytePattern::must_parse(H3T_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(fn_addr) =
                    find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                out.push(HookCandidate {
                    address: fn_addr,
                    config: HookConfig::h3t(),
                });
                return true;
            }
        }
        false
    }

    fn scan_h3n(input: &dyn ScanInput, out: &mut Vec<HookCandidate>) -> bool {
        let pat = BytePattern::must_parse(H3N_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes)
                && let Some(addr) = range.base.checked_add(offset)
                && let Some(&disp_byte) = range.bytes.get(offset + H3N_EBPOFF_BYTE)
            {
                let ebp_offset = 0x100usize.wrapping_sub(disp_byte as usize);
                H3N_EBP_OFFSET.store(ebp_offset, std::sync::atomic::Ordering::Relaxed);
                out.push(HookCandidate {
                    address: addr,
                    config: HookConfig::h3n(),
                });
                return true;
            }
        }
        false
    }
}

super::impl_engine_adapter!(SiglusAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/siglus.rs"]
mod tests;
