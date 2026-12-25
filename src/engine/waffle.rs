use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::embed_restore::RestoreSlot;
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_funcstart, iter_near_call_address,
};
use super::text_union::{text_union_object_size, text_union_set_text_ops};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::{BytePattern, Pattern};
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;
use std::sync::Mutex;

pub const FILE_EVIDENCE: &str = "cfg.pak";

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

const WAFFLE2_SIG: &str = "50 8b ce c6 45 fc ?? 89 75 d4 e8 ?? ?? ?? ?? 8d 45 dc";

const HOOKX_SIG: &str = "ff 75 40 8d 8d dc 00 00 00 e8 72 53 f4 ff";

const H1_SIG: &str = concat!(
    "8b 5d 08 42 8b c3 2b c7 03 d0 8b 45 14 8d 0c 33 89 55 18 2b d1 52 ",
    "0f be 30 56 89 75 0c 51"
);

const H2_SIG: &str = "8a 01 41 84 c0 ?? ?? 2b ca 8d 45 ec 51 50 8b cf e8 ?? ?? ?? ??";

const WAFFLE3NEW_SIG: &str = concat!(
    "c7 ?? ?? 01 00 00 00 e8 ?? ?? ?? ?? eb ?? 8d 4d ?? e8 ?? ?? ?? ?? ",
    "8a 08 88 4d ?? ff 75 ?? e8 ?? ?? ?? ?? 83 c4 04 84 c0 75 ??"
);

const FANTACY_SIG: &str = concat!(
    "33 c9 6a 04 5a f7 e2 0f 90 c1 f7 d9 0b c8 51 e8 ?? ?? ?? ?? ",
    "8b 8b ?? ?? ?? ?? c1 e1 02 51 6a 00 50 89 45 ?? e8 ?? ?? ?? ??"
);
const FANTACY_SIG2: &str = concat!(
    "6a 04 59 f7 e1 6a ff 59 0f 42 c1 50 e8 ?? ?? ?? ?? ",
    "8b 8b ?? ?? ?? ?? c1 e1 02 51 6a 00 50 89 45 ?? e8 ?? ?? ?? ??"
);
const FANTACY_START: &str = "55 8d ac 24 ?? ?? ?? ??";
const FANTACY_RANGE_A: usize = 0x100;
const FANTACY_RANGE_B: usize = 0x180;

const WAFFLE8_SIG: &str = concat!(
    "55 8d ac 24 ?? ?? ?? ?? 81 ec ?? ?? ?? ?? 6a ff 68 ?? ?? ?? ?? ",
    "64 a1 00 00 00 00 50 81 ec ?? ?? ?? ?? a1 ?? ?? ?? ?? 33 c5 ",
    "89 85 ?? ?? ?? ?? 53 56 57 50 8d 45 ?? 64 a3 00 00 00 00 ",
    "8b d9 89 5d ?? 8b b5 ?? ?? ?? ?? 33 c0"
);

const WAFFLE6_SIG: &str = "c5 f9 ef c0 c5 f9 6e c9 c4 e2 71 00 c0 c4 e3 7d 18 d0 01 03 d0 66 90";
const WAFFLE6_START: &str = "55 8b ec 51 8b 45 08";
const WAFFLE6_WINDOW: usize = 0x40;

const SILKLIP_SIG: &str = concat!(
    "c7 45 fc 06 00 00 00 e8 ?? ?? ?? ?? 6a ff ?? ",
    "8d ?? ?? ?? ?? ?? ?? 8d 4d ?? e8 ?? ?? ?? ?? ",
    "6a ff ?? 8d ?? ?? ?? ?? ?? ?? 8d 4d ?? e8 ?? ?? ?? ??"
);
const SILKLIP_OFF_1: usize = 7 + 5;
const SILKLIP_OFF_2: usize = 7 + 5 + 2 + 1 + 6 + 1 + 3 + 5;

const SCENARIO_HOOK_SIG: &str = "8b f1 39 6b 14 73 05";

fn filterline(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let filtered = re_sub_bytes(buffer.as_bytes(), "[\\n\\r]+(\\x81\\x40)*", "");
    buffer.assign_bytes(&filtered);
}

fn read_text_union_a(ptr: usize) -> Vec<u8> {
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
    let text_ptr = if capacity < 16 {
        ptr
    } else {
        crate::engine::safe_read::u32(ptr).unwrap_or(0) as usize
    };
    if text_ptr == 0 {
        return Vec::new();
    }
    crate::engine::safe_read::bytes(text_ptr, size).unwrap_or_default()
}

fn waffle5_object_address(context: &HookContext) -> usize {
    const SECOND_STACK_SLOT_OFFSET: usize = 4;
    crate::engine::safe_read::u32((context.stack as usize).wrapping_add(SECOND_STACK_SLOT_OFFSET))
        .unwrap_or(0) as usize
}

fn waffle5_text_fun(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let arg = waffle5_object_address(context);
    let bytes = read_text_union_a(arg);
    buffer.assign_bytes(&bytes);
}

pub(crate) fn waffle5_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let object_address = waffle5_object_address(context);
    let text = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let ops = text_union_set_text_ops(object_address, text, 1)?;
    Some(EmbedWrite { ops })
}

static H1_LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn h1_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if all_ascii_bytes(buffer.as_bytes()) {
        buffer.clear();
        return;
    }
    let mut last = H1_LAST.lock().expect("H1_LAST mutex");
    if *last == buffer.as_bytes() {
        buffer.clear();
        return;
    }
    *last = buffer.as_bytes().to_vec();
}

fn ansi_string_config(
    name: &'static str,
    source: ExtractionSource,
    no_context: bool,
) -> HookConfig {
    let mut hook_type = HookType::USING_STRING.union(HookType::CODEC_ANSI_LE);
    if no_context {
        hook_type = hook_type.union(HookType::NO_CONTEXT);
    }
    HookConfig {
        architecture: Architecture::X86,
        name,
        hook_type,
        extraction: ExtractionSpec::new(
            source,
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn waffle2_config() -> HookConfig {
    let mut config =
        ansi_string_config("WAFFLE2", ExtractionSource::Register(Register::Eax), false);
    config.extraction.indirect = Indirection::Indirect { index: 0 };

    config.hook_type = HookType::DATA_INDIRECT;
    config.extraction.encoding = SourceEncoding::Ansi { codepage: 0 };
    config
}

fn hookx_config() -> HookConfig {
    let mut config = ansi_string_config("waffle", ExtractionSource::Register(Register::Eax), true);
    config.hook_type = HookType::NO_CONTEXT.union(HookType::DATA_INDIRECT);
    config.extraction.indirect = Indirection::Indirect { index: 0 };
    config
}

fn h1_config() -> HookConfig {
    let mut config = ansi_string_config(
        "waffle3",
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
        false,
    );
    config.filter = Some(h1_filter);
    config
}

fn h2_config() -> HookConfig {
    ansi_string_config("waffle4", ExtractionSource::Register(Register::Eax), false)
}

fn waffle3new_config() -> HookConfig {
    let mut config =
        ansi_string_config("waffle3", ExtractionSource::Register(Register::Eax), false);
    config.hook_type = HookType::DATA_INDIRECT;
    config.extraction.indirect = Indirection::Indirect { index: 0 };
    config
}

fn waffle5_config() -> HookConfig {
    let mut config = ansi_string_config(
        "waffle5",
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
        false,
    );
    config.hook_type = HookType::EMBED_ABLE
        .union(HookType::USING_STRING)
        .union(HookType::EMBED_DYNA_SJIS);
    config.text_fun = Some(waffle5_text_fun);
    config.filter = Some(filterline);
    config
}

fn waffle6_config() -> HookConfig {
    let mut config = ansi_string_config(
        "waffle6",
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
        false,
    );
    config.filter = Some(filterline);
    config
}

fn waffle8_config() -> HookConfig {
    let mut config = ansi_string_config(
        "waffle8",
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
        false,
    );
    config.hook_type = HookType::EMBED_ABLE
        .union(HookType::FULL_STRING)
        .union(HookType::EMBED_DYNA_SJIS)
        .union(HookType::NO_CONTEXT);
    config.text_fun = Some(waffle5_text_fun);
    config.filter = Some(filterline);
    config
}

fn silklip_config() -> HookConfig {
    let mut config = ansi_string_config("waffle7", ExtractionSource::Register(Register::Edx), true);
    config.filter = Some(filterline);
    config
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScenarioRole {
    Scenario,
    Name,
}

fn scenario_read_u32_at(range: &ScanRange, addr: usize) -> Option<u32> {
    let idx = addr.checked_sub(range.base)?;
    let end = idx.checked_add(4)?;
    let bytes: [u8; 4] = range.bytes.get(idx..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn scenario_hook_role(range: &ScanRange, addr: usize) -> Option<ScenarioRole> {
    const SCENARIO_MARKER_BYTES_BEFORE_CALL: usize = 8;
    const SCENARIO_MARKER: u32 = 0x248c_8d50;
    const NAME_MARKER_BYTES_BEFORE_CALL: usize = 11;
    const NAME_MARKER_MASK: u32 = 0x00ff_ffff;
    const NAME_MARKER: u32 = 0x0024_84c7;
    if let Some(value) = addr
        .checked_sub(SCENARIO_MARKER_BYTES_BEFORE_CALL)
        .and_then(|a| scenario_read_u32_at(range, a))
        && value == SCENARIO_MARKER
    {
        return Some(ScenarioRole::Scenario);
    }
    if let Some(value) = addr
        .checked_sub(NAME_MARKER_BYTES_BEFORE_CALL)
        .and_then(|a| scenario_read_u32_at(range, a))
        && value & NAME_MARKER_MASK == NAME_MARKER
    {
        return Some(ScenarioRole::Name);
    }
    None
}

fn scenario_object_address(context: &HookContext) -> Option<usize> {
    let arg1 = unsafe { context.read_stack_slot(0) }?;
    const TEXT_UNION_OFFSET_IN_ARG1: usize = 4;
    arg1.checked_add(TEXT_UNION_OFFSET_IN_ARG1)
}

fn scenario_read_text_union_a(object_address: usize) -> Option<Vec<u8>> {
    if object_address == 0 {
        return None;
    }
    const SIZE_OFFSET: usize = 0x10;
    let ptr_size = std::mem::size_of::<usize>();
    let size = crate::engine::safe_read::u32(object_address.checked_add(SIZE_OFFSET)?)?;
    let capacity = crate::engine::safe_read::u32(
        object_address
            .checked_add(SIZE_OFFSET)?
            .checked_add(ptr_size)?,
    )?;
    if size == 0 || size > capacity {
        return None;
    }
    const SHORT_TEXT_CAPACITY: u32 = 0x10;
    let text_addr = if capacity < SHORT_TEXT_CAPACITY {
        object_address
    } else {
        crate::engine::safe_read::usize(object_address)?
    };
    crate::engine::safe_read::bytes(text_addr, size as usize)
}

fn scenario_hook_before(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(address) = scenario_object_address(context) else {
        return;
    };
    let Some(bytes) = scenario_read_text_union_a(address) else {
        return;
    };
    buffer.assign_bytes(&bytes);
}

static WAFFLE_SCENARIO_RESTORE: RestoreSlot = RestoreSlot::new();

pub(crate) fn embed_waffle_scenario_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let address = scenario_object_address(context)?;
    if !WAFFLE_SCENARIO_RESTORE.save(address, text_union_object_size()) {
        return None;
    }
    let text = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let ops = text_union_set_text_ops(address, text, 1)?;
    Some(EmbedWrite { ops })
}

fn scenario_hook_clear(
    _context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    WAFFLE_SCENARIO_RESTORE.restore();
}

fn embed_waffle_scenario_extraction() -> ExtractionSpec {
    ExtractionSpec::new(
        ExtractionSource::BaseOffset(0),
        SourceEncoding::Ansi { codepage: 0 },
        Indirection::Direct,
    )
}

fn embed_waffle_before(name: &'static str) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name,
        hook_type: HookType::DATA_INDIRECT
            | HookType::USING_STRING
            | HookType::EMBED_ABLE
            | HookType::NO_CONTEXT
            | HookType::EMBED_DYNA_SJIS,
        extraction: embed_waffle_scenario_extraction(),
        split: None,
        filter: None,
        text_fun: Some(scenario_hook_before),
        line_separator: &[],
    }
}

fn embed_waffle_clear_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "EmbedWaffle_clear",
        hook_type: HookType::empty(),
        extraction: embed_waffle_scenario_extraction(),
        split: None,
        filter: None,
        text_fun: Some(scenario_hook_clear),
        line_separator: &[],
    }
}

fn scenario_hook_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(SCENARIO_HOOK_SIG);
    for range in input.ranges() {
        let Some(offset) = pattern.find(&range.bytes) else {
            continue;
        };
        let Some(match_addr) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };

        const NEAR_CALL_LEN: usize = 5;
        let mut candidates = Vec::new();
        iter_near_call_address(range, Architecture::X86, func_addr, 0, 0, |addr| {
            let name = match scenario_hook_role(range, addr) {
                Some(ScenarioRole::Scenario) => "EmbedWaffle_Scenario",
                Some(ScenarioRole::Name) => "EmbedWaffle_name",
                None => return true,
            };
            if let Some(after_addr) = addr.checked_add(NEAR_CALL_LEN) {
                candidates.push(HookCandidate {
                    address: addr,
                    config: embed_waffle_before(name),
                });
                candidates.push(HookCandidate {
                    address: after_addr,
                    config: embed_waffle_clear_config(),
                });
            }
            true
        });
        return candidates;
    }
    Vec::new()
}

fn find_first(range: &ScanRange, pattern: &Pattern) -> Option<usize> {
    range.base.checked_add(pattern.find(&range.bytes)?)
}

fn hh(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let mut out = h1_candidates(input);
    out.extend(h2_candidates(input));
    out
}

fn h2_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(H2_SIG);
    let mut out = Vec::new();
    for range in input.ranges() {
        let mut cursor = 0usize;
        while let Some(offset) = pattern.find(&range.bytes[cursor..]) {
            let addr = range.base + cursor + offset;
            out.push(HookCandidate {
                address: addr + H2_SIG.split_whitespace().count() - 5,
                config: h2_config(),
            });
            cursor += offset + 1;
        }
    }
    out
}

fn h1_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(H1_SIG);
    for range in input.ranges() {
        let Some(addr) = find_first(range, &pattern) else {
            continue;
        };
        let Some(func) = find_funcstart(range, addr, 0x200) else {
            continue;
        };
        return vec![HookCandidate {
            address: func,
            config: h1_config(),
        }];
    }
    Vec::new()
}

pub fn waffle_x86(input: &dyn ScanInput) -> Vec<HookCandidate> {
    if input.architecture() != Architecture::X86 {
        return Vec::new();
    }
    let mut out = scenario_hook_candidates(input);

    let waffle2 = BytePattern::must_parse(WAFFLE2_SIG);
    for range in input.ranges() {
        if let Some(addr) = find_first(range, &waffle2) {
            out.push(HookCandidate {
                address: addr,
                config: waffle2_config(),
            });
            break;
        }
    }

    let hookx = BytePattern::must_parse(HOOKX_SIG);
    let hookx_len = HOOKX_SIG.split_whitespace().count();
    for range in input.ranges() {
        if let Some(addr) = find_first(range, &hookx) {
            out.push(HookCandidate {
                address: addr + hookx_len,
                config: hookx_config(),
            });
            break;
        }
    }

    out.extend(hh(input));
    let waffle3new = BytePattern::must_parse(WAFFLE3NEW_SIG);
    let waffle3new_len = WAFFLE3NEW_SIG.split_whitespace().count();
    for range in input.ranges() {
        if let Some(addr) = find_first(range, &waffle3new) {
            out.push(HookCandidate {
                address: addr + waffle3new_len - 20,
                config: waffle3new_config(),
            });
            break;
        }
    }

    const FALLBACK_STRATEGIES: [fn(&dyn ScanInput) -> Vec<HookCandidate>; 4] =
        [waffle8, fantacyfhd, waffle6, silklip];
    if out.is_empty() {
        for strategy in FALLBACK_STRATEGIES {
            out = strategy(input);
            if !out.is_empty() {
                break;
            }
        }
    }
    out
}

fn waffle6(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(WAFFLE6_SIG);
    let start = BytePattern::must_parse(WAFFLE6_START);
    for range in input.ranges() {
        let Some(addr) = find_first(range, &pattern) else {
            continue;
        };
        return super::scan::reverse_find_in_range(&start, range, addr, WAFFLE6_WINDOW)
            .map(|address| HookCandidate {
                address,
                config: waffle6_config(),
            })
            .into_iter()
            .collect();
    }
    Vec::new()
}

fn silklip(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(SILKLIP_SIG);
    for range in input.ranges() {
        let Some(addr) = find_first(range, &pattern) else {
            continue;
        };
        return [SILKLIP_OFF_1, SILKLIP_OFF_2]
            .map(|offset| HookCandidate {
                address: addr + offset,
                config: silklip_config(),
            })
            .into();
    }
    Vec::new()
}

fn waffle8(input: &dyn ScanInput) -> Vec<HookCandidate> {
    let pattern = BytePattern::must_parse(WAFFLE8_SIG);
    input
        .ranges()
        .iter()
        .find_map(|range| find_first(range, &pattern))
        .map(|address| HookCandidate {
            address,
            config: waffle8_config(),
        })
        .into_iter()
        .collect()
}

fn fantacyfhd(input: &dyn ScanInput) -> Vec<HookCandidate> {
    fantacyfhd_candidate(input).into_iter().collect()
}

fn fantacyfhd_candidate(input: &dyn ScanInput) -> Option<HookCandidate> {
    for range in input.ranges() {
        let (pattern, window) = (BytePattern::must_parse(FANTACY_SIG), FANTACY_RANGE_A);
        let start = BytePattern::must_parse(FANTACY_START);
        let found = find_first(range, &pattern)
            .map(|addr| (addr, window))
            .or_else(|| {
                find_first(range, &BytePattern::must_parse(FANTACY_SIG2))
                    .map(|addr| (addr, FANTACY_RANGE_B))
            });
        let Some((addr, window)) = found else {
            continue;
        };
        let func = super::scan::reverse_find_in_range(&start, range, addr, window)?;
        return Some(HookCandidate {
            address: func,
            config: waffle5_config(),
        });
    }
    None
}

pub const GLYPH_TEXT_EXTENT_MODULE: &str = "gdi32.dll";
pub const GLYPH_TEXT_EXTENT_SYMBOL: &str = "GetTextExtentPoint32A";

#[cfg(target_arch = "x86")]
fn waffle_dynamic_trigger_config() -> HookConfig {
    let mut config = ansi_string_config(
        "Waffle",
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
        false,
    );
    config.hook_type = HookType::DATA_INDIRECT;
    config.extraction.indirect = Indirection::Indirect { index: 4 };
    config
}

#[cfg(target_arch = "x86")]
fn waffle_push_handler_offsets(bytes: &[u8], handler: u32) -> impl Iterator<Item = usize> + '_ {
    const SKIP_HEADER: usize = 0x1000;
    const PUSH_IMM32_OPCODE: u8 = 0x68;
    let needle = handler.to_le_bytes();
    let limit = bytes.len().saturating_sub(4);
    (SKIP_HEADER.max(1)..limit).filter(move |&idx| {
        bytes[idx - 1] == PUSH_IMM32_OPCODE && bytes.get(idx..idx + 4) == Some(needle.as_slice())
    })
}

#[cfg(target_arch = "x86")]
fn waffle_find_push_handler(range: &ScanRange, handler: u32) -> Option<usize> {
    const HANDLER_FUNCTION_SEARCH: usize = 0x40;
    for idx in waffle_push_handler_offsets(&range.bytes, handler) {
        let addr = range.base.checked_add(idx)?;
        if let Some(func) = find_enclosing_aligned_function(range, addr, HANDLER_FUNCTION_SEARCH) {
            return Some(func);
        }
    }
    None
}

#[cfg(target_arch = "x86")]
fn live_main_module_range() -> Option<ScanRange> {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
    if base == 0 {
        return None;
    }
    let (start, stop) =
        crate::discovery::query_module_limits(base, 0, crate::discovery::PageProtection::ReadOnly)
            .ok()?;
    if stop <= start {
        return None;
    }
    let bytes = crate::engine::safe_read::bytes(start, stop - start)?;
    ScanRange::new(start, bytes, true)
}

fn waffle_dynamic_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    #[cfg(target_arch = "x86")]
    {
        const GAME_SEH_NODE_ORDINAL: usize = 4;
        let Some(node) = super::seh_chain::select_live_seh_game_node(GAME_SEH_NODE_ORDINAL) else {
            return TriggerOutcome::Miss;
        };
        let Some(range) = live_main_module_range() else {
            return TriggerOutcome::Miss;
        };
        let Some(target) = waffle_find_push_handler(&range, node.handler as u32) else {
            return TriggerOutcome::Miss;
        };
        context.install(HookCandidate {
            address: target,
            config: waffle_dynamic_trigger_config(),
        });
        TriggerOutcome::Matched
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = context;
        TriggerOutcome::Miss
    }
}

pub fn waffle_dynamic_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        GLYPH_TEXT_EXTENT_MODULE,
        GLYPH_TEXT_EXTENT_SYMBOL,
        TriggerRearmPolicy::OnInstallFailure,
        waffle_dynamic_trigger,
    )
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaffleAdapter;

impl WaffleAdapter {
    pub const fn name(self) -> &'static str {
        "Waffle"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> super::check::CheckBy {
        super::check::CheckBy::File(FILE_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if super::check::check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        let candidates = waffle_x86(input);
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/waffle.rs"]
mod tests;
