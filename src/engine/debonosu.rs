use std::sync::atomic::{AtomicU8, Ordering};

use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    find_enclosing_aligned_function, find_iat_call_or_mov_all, find_import_entry,
    find_push_imm32_in_range, main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_ansi;

pub const DEBONOSU_NAME_SIG: &str =
    "55 8B EC 81 EC ?? ?? ?? ?? 8B 45 08 53 56 8B F1 85 C0 8D 4D F0 0F 45 C8 57";

pub const DEBONOSU2_FALLBACK_SIG: &str = "50 FF 75 14 8B CE FF 75 10";

pub const D3DFONT_DRAW_MARKER: &[u8] = b"D3DFont::Dra";

pub const DEBONOSU_SCENARIO_SIG: &str = "68 ?? ?? ?? ?? b8 ?? ?? ?? ??";

fn find_enclosing_function_after_int3(
    range: &ScanRange,
    start: usize,
    back_range: usize,
    step: usize,
) -> Option<usize> {
    let mut i = start & !0xf;
    let boundary = i.wrapping_sub(back_range);
    while i > boundary {
        let idx = i.checked_sub(range.base)?;
        if idx < 4 {
            return None;
        }
        let dword = u32::from_le_bytes(range.bytes[idx - 4..idx].try_into().expect("4-byte slice"));
        if dword == 0xcccc_cccc {
            return Some(i);
        }
        if i < step {
            return None;
        }
        i -= step;
    }
    None
}

pub fn debonosu_ruby_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let bytes = re_sub_ansi(buffer.as_bytes(), hp, r"\{(.*?)/(.*?)\}", Some(1));
    buffer.assign_bytes(&bytes);
}

pub fn debox_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    if all_ascii_bytes(buffer.as_bytes()) {
        buffer.clear();
        return;
    }
    let bytes = re_sub_ansi(buffer.as_bytes(), hp, r"\{(.*?)/(.*?)\}", Some(1));
    buffer.assign_bytes(&bytes);
}

static DEBONOSU_TYPE: AtomicU8 = AtomicU8::new(DEBONOSU_TYPE_UNKNOWN);

const ADD_ESP_OPCODE: u16 = 0xc483;

const DEBONOSU_TYPE_UNKNOWN: u8 = 0;
const DEBONOSU_TYPE_OLD: u8 = 1;
const DEBONOSU_TYPE_NEW: u8 = 2;

fn debonosu_read_c_string(ptr: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE)
}

pub fn debonosu_scenario_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let mut kind = DEBONOSU_TYPE.load(Ordering::Acquire);
    if kind == DEBONOSU_TYPE_UNKNOWN {
        let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
        kind = if crate::engine::safe_read::u16(retaddr) == Some(ADD_ESP_OPCODE) {
            DEBONOSU_TYPE_OLD
        } else {
            DEBONOSU_TYPE_NEW
        };
        DEBONOSU_TYPE.store(kind, Ordering::Release);
    }

    let text_ptr = if kind == DEBONOSU_TYPE_OLD {
        unsafe { context.read_stack_slot(1) }.unwrap_or(0)
    } else {
        #[cfg(target_arch = "x86")]
        {
            context.eax
        }
        #[cfg(not(target_arch = "x86"))]
        {
            0
        }
    };

    buffer.assign_bytes(&debonosu_read_c_string(text_ptr));
    *split = Some(crate::engine::pipeline::FIXED_SPLIT_VALUE);
}

pub(crate) fn debonosu_scenario_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let kind = DEBONOSU_TYPE.load(Ordering::Acquire);
    if kind == DEBONOSU_TYPE_UNKNOWN {
        return None;
    }

    let text = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut buffer = text.to_vec();
    buffer.push(0);

    if kind == DEBONOSU_TYPE_OLD {
        let slot_address = context.stack_slot_address(1)?;
        Some(EmbedWrite::memory(slot_address, buffer))
    } else {
        Some(EmbedWrite::register(Register::Ecx, buffer))
    }
}

impl HookConfig {
    pub fn scenario() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Debonosu",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::USING_SPLIT
                | HookType::FIXING_SPLIT
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(debonosu_ruby_filter),
            text_fun: Some(debonosu_scenario_text_fun),
            line_separator: &[],
        }
    }

    pub fn name_hook() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "DebonosuName",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::USING_SPLIT
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn debonosu2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Debonosu2",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(20),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn debox() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "debonosu",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(debox_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DebonosuAdapter;

impl DebonosuAdapter {
    pub const fn name(self) -> &'static str {
        "Debonosu"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            let has_bmp = FileEvidence::parse("bmp.pak").matches_any(input)
                || FileEvidence::parse("EN/bmp.pak").matches_any(input)
                || FileEvidence::parse("ZHCN/bmp.pak").matches_any(input)
                || FileEvidence::parse("ZHTW/bmp.pak").matches_any(input);
            let has_dsetup = FileEvidence::parse("dsetup.dll").matches_any(input);
            has_bmp && has_dsetup
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let has_bmp = FileEvidence::parse("bmp.pak").matches_any(input)
            || FileEvidence::parse("EN/bmp.pak").matches_any(input)
            || FileEvidence::parse("ZHCN/bmp.pak").matches_any(input)
            || FileEvidence::parse("ZHTW/bmp.pak").matches_any(input);
        let has_dsetup = FileEvidence::parse("dsetup.dll").matches_any(input);

        if has_bmp && has_dsetup {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_debox(input, None)
    }

    pub fn discover_debox(
        self,
        input: &dyn ScanInput,
        lua_tolstring: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let lua_tolstring_slot = lua_tolstring.and_then(|fun| {
            let main_ranges = input.readable_main_ranges();
            let module_base = main_module_base(main_ranges)?;
            find_import_entry(main_ranges, module_base, fun)
        });

        let mut candidates = Vec::new();
        let mut debonosu2_done = false;
        let pat_name = BytePattern::must_parse(DEBONOSU_NAME_SIG);
        let pat_scen = BytePattern::must_parse(DEBONOSU_SCENARIO_SIG);
        let pat_fallback = BytePattern::must_parse(DEBONOSU2_FALLBACK_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_scen.scan(&range.bytes) {
                if let Some(fn_addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|addr| find_enclosing_aligned_function(range, addr, 0x200))
                {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::scenario(),
                    });
                }
            }

            for offset in pat_name.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::name_hook(),
                    });
                }
            }

            if !debonosu2_done {
                let mut site = None;
                if let Ok(marker) = BytePattern::from_bytes_mask(
                    D3DFONT_DRAW_MARKER,
                    &vec![u8::MAX; D3DFONT_DRAW_MARKER.len()],
                ) && let Some(marker_off) = marker.find(&range.bytes)
                    && let Some(str_addr) = range.base.checked_add(marker_off)
                {
                    site = find_push_imm32_in_range(
                        range,
                        str_addr,
                        range.base,
                        range.base + range.bytes.len(),
                    );
                }
                if site.is_none()
                    && let Some(off) = pat_fallback.find(&range.bytes)
                {
                    site = range.base.checked_add(off);
                }
                if let Some(site) = site
                    && let Some(fn_addr) = find_enclosing_function_after_int3(
                        range,
                        site,
                        MAX_FUNCTION_SIZE_DEFAULT,
                        0x10,
                    )
                {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::debonosu2(),
                    });
                    debonosu2_done = true;
                }
            }

            if let Some(slot) = lua_tolstring_slot {
                for addr in find_iat_call_or_mov_all(range, slot) {
                    if let Some(site) = addr.checked_add(6) {
                        candidates.push(HookCandidate {
                            address: site,
                            config: HookConfig::debox(),
                        });
                    }
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

const MAX_FUNCTION_SIZE_DEFAULT: usize = 0x800;

#[cfg(test)]
#[path = "../../tests/unit/engine/debonosu.rs"]
mod tests;
