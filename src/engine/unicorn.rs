use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::check::{FileEvidence, check_file_all, check_file_any};
use super::config::{
    AddressResolution, EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate,
    HookConfig, Indirection, SourceEncoding, StackSlot, X86StackSlot, run_all_strategies,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const INSERT_SIG: &str = "2B CE 8B F8";

const ANESEN_SIG: &str = "83 FF 20 ?? ?? 0F 84 ?? ?? ?? ?? 81 FF 40 81 00 00 0F 84";

const SIG_UNICORN_EMBED_BEFORE: &str = "8b 81 ?? ?? ?? ?? 8b 54 24 04 56 33 f6 80 38 00";

const SIG_UNICORN_EMBED_AFTER: &str = "c2 04 00 cc";

const UNICORN_AFTER_SEARCH_WINDOW: usize = 0x200;

const SIG_UNICORN_OTHER: &str = "72 0e 8b 46 04 5f c6 00 00 8b c6 5e 5d c2 08 00";

const ROLE_UNKNOWN: usize = 0;
const ROLE_SCENARIO: usize = 1;
const ROLE_NAME: usize = 2;

static TEXT_OFFSET: AtomicUsize = AtomicUsize::new(0);

const TEXT_STORAGE_MAX: usize = 4096;

const MAX_CONTINUATION_LINES: usize = 64;

static UNICORN_TEXT_CACHE: Mutex<VecDeque<u64>> = Mutex::new(VecDeque::new());

const TEXT_CACHE_CAPACITY: usize = 30;

struct UnicornPendingWrite {
    target_address: usize,
    source: Vec<u8>,
}

static UNICORN_PENDING_WRITE: Mutex<Option<UnicornPendingWrite>> = Mutex::new(None);

impl HookConfig {
    pub fn unicorn() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Unicorn",
            hook_type: HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(super::config::Register::Edi),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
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

    pub fn unicorn_anesen() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Unicorn_Anesen",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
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

    fn unicorn_embed_extraction() -> ExtractionSpec {
        ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        )
    }

    pub fn embed_unicorn_before() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EMbedUnicorn",
            hook_type: HookType::EMBED_ABLE | HookType::EMBED_DYNA_SJIS | HookType::USING_STRING,
            extraction: Self::unicorn_embed_extraction(),
            split: None,
            filter: None,
            text_fun: Some(unicorn_embed_text_fun),
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    pub fn embed_unicorn_after() -> Self {
        Self {
            name: "EMbedUnicorn",
            text_fun: Some(unicorn_embed_text_fun_after),
            ..Self::embed_unicorn_before()
        }
    }

    pub fn embed_unicorn_other() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EMbedUnicornOther",
            hook_type: HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT
                | HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(unicorn_other_text_fun),
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }
}

fn djb2(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 5381;
    for &byte in bytes {
        hash = hash.wrapping_mul(33).wrapping_add(u64::from(byte));
    }
    hash
}

fn text_cache_put(hash: u64) {
    let Ok(mut cache) = UNICORN_TEXT_CACHE.lock() else {
        return;
    };
    cache.retain(|&existing| existing != hash);
    cache.push_front(hash);
    while cache.len() > TEXT_CACHE_CAPACITY {
        cache.pop_back();
    }
}

fn text_cache_contains(hash: u64) -> bool {
    UNICORN_TEXT_CACHE
        .lock()
        .map(|cache| cache.contains(&hash))
        .unwrap_or(false)
}

fn cstr_at(address: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(address, TEXT_STORAGE_MAX)
}

const TEXT_SEPARATOR_LEN: usize = 13;

fn is_text_separator(address: usize) -> bool {
    let Some(bytes) = crate::engine::safe_read::bytes(address, TEXT_SEPARATOR_LEN) else {
        return false;
    };
    bytes[0..4] == [0, 0, 0, 0] && bytes[8..TEXT_SEPARATOR_LEN] == [0xff, 0xff, 0xff, 0xff, 0x0a]
}

fn text_storage_load(text_address: usize) -> Vec<u8> {
    const SEPARATOR_NEWLINE_OFFSET: usize = TEXT_SEPARATOR_LEN - 1;
    let mut data = cstr_at(text_address);
    let mut p = text_address.wrapping_add(data.len());
    let mut lines = 0usize;
    while lines < MAX_CONTINUATION_LINES && is_text_separator(p) {
        lines += 1;
        p = p.wrapping_add(SEPARATOR_NEWLINE_OFFSET);
        let seg = cstr_at(p);
        data.extend_from_slice(&seg);
        p = p.wrapping_add(seg.len());
    }
    data
}

fn text_storage_save_ops(text_address: usize) -> Vec<EmbedOp> {
    let mut ops = Vec::new();
    let first = cstr_at(text_address);
    let mut p = text_address.wrapping_add(first.len());
    let mut lines = 0usize;
    while lines < MAX_CONTINUATION_LINES && is_text_separator(p) {
        lines += 1;
        p = p.wrapping_add(TEXT_SEPARATOR_LEN);
        let seg = cstr_at(p);
        if seg.is_empty() {
            continue;
        }
        ops.push(EmbedOp::InPlace {
            address: p,
            bytes: vec![b' '; seg.len()],
        });
        p = p.wrapping_add(seg.len());
    }
    ops
}

#[cfg(target_arch = "x86")]
fn reg_ecx(context: &HookContext) -> usize {
    context.ecx
}

#[cfg(not(target_arch = "x86"))]
fn reg_ecx(_context: &HookContext) -> usize {
    0
}

fn detect_role(retaddr: usize) -> usize {
    let read_masked =
        |addr: usize| crate::engine::safe_read::u32(addr).map(|value| value & 0x00ff_ffff);
    let far8 = retaddr.checked_sub(13).and_then(read_masked);
    let far4 = retaddr.checked_sub(9).and_then(read_masked);
    if far8 == Some(0x0024_84c6) {
        ROLE_SCENARIO
    } else if far8 == Some(0x0024_848d) || far4 == Some(0x0024_4489) {
        ROLE_NAME
    } else {
        ROLE_UNKNOWN
    }
}

fn read_text_pointer(context: &HookContext) -> Option<usize> {
    let ecx = reg_ecx(context);
    let offset = TEXT_OFFSET.load(Ordering::Relaxed);
    let addr = ecx.checked_add(offset)?;
    crate::engine::safe_read::usize(addr)
}

struct UnicornRoleContext {
    role: usize,
    text_address: usize,
    text_storage_enabled: bool,
    old_data: Vec<u8>,
}

fn unicorn_role_context(context: &HookContext) -> Option<UnicornRoleContext> {
    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    let role = detect_role(retaddr);
    if role == ROLE_UNKNOWN {
        return None;
    }
    let text_address = read_text_pointer(context)?;
    if text_address == 0 {
        return None;
    }
    let text_bytes = cstr_at(text_address);
    if text_bytes.is_empty() || all_ascii_bytes(&text_bytes) {
        return None;
    }
    let text_storage_enabled =
        role == ROLE_SCENARIO && crate::discovery::is_address_writable(text_address);
    let mut old_data = if text_storage_enabled {
        text_storage_load(text_address)
    } else {
        text_bytes
    };
    if role == ROLE_NAME {
        const SJIS_IDEOGRAPHIC_SPACE: &[u8] = b"\x81\x40";
        old_data = crate::stringutils::str_replace_shiftjis(&old_data, SJIS_IDEOGRAPHIC_SPACE, b"");
    }
    Some(UnicornRoleContext {
        role,
        text_address,
        text_storage_enabled,
        old_data,
    })
}

pub fn unicorn_embed_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let Some(role_context) = unicorn_role_context(context) else {
        return;
    };
    *split = Some(role_context.role);
    buffer.assign_bytes(&role_context.old_data);
}

pub(crate) fn unicorn_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let role_context = unicorn_role_context(context)?;
    let new_data = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end])
        .to_vec();
    if role_context.old_data == new_data {
        return None;
    }

    let mut ops = Vec::new();
    if role_context.text_storage_enabled {
        ops.extend(text_storage_save_ops(role_context.text_address));
    }

    let target_address = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    text_cache_put(djb2(&new_data));
    if target_address != 0
        && let Ok(mut pending) = UNICORN_PENDING_WRITE.lock()
    {
        *pending = Some(UnicornPendingWrite {
            target_address,
            source: new_data,
        });
    }

    if ops.is_empty() {
        None
    } else {
        Some(EmbedWrite { ops })
    }
}

pub fn unicorn_embed_text_fun_after(
    _context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(pending) = UNICORN_PENDING_WRITE
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
    else {
        return;
    };
    let current_len = cstr_at(pending.target_address).len();
    let mut bytes = pending.source;
    bytes.truncate(current_len);
    bytes.push(0);
    let _ = crate::engine::safe_write::bytes(pending.target_address, &bytes);
}

pub fn unicorn_other_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    match crate::engine::safe_read::u16(retaddr) {
        Some(0xeed9) | Some(0x08eb) => {}
        _ => return,
    }
    let Some(text_address) = (unsafe { context.read_stack_slot(1) }) else {
        return;
    };
    let size_raw = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    let size = (size_raw as u32) as i32;
    if text_address == 0 || size <= 2 {
        return;
    }
    let size = size as usize;
    let text = cstr_at(text_address);
    if text.len() != size || all_ascii_bytes(&text) {
        return;
    }
    if text_cache_contains(djb2(&text)) {
        return;
    }
    buffer.assign_bytes(&text);
}

pub(crate) fn unicorn_other_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let new_data = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end])
        .to_vec();
    let slot1 = context.stack_slot_address(1)?;
    let slot2 = context.stack_slot_address(2)?;
    let size = new_data.len();
    let mut buffer = new_data;
    buffer.push(0);
    Some(EmbedWrite {
        ops: vec![
            EmbedOp::PointerToMemory {
                slot_address: slot1,
                buffer,
            },
            EmbedOp::InPlace {
                address: slot2,
                bytes: size.to_ne_bytes().to_vec(),
            },
        ],
    })
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UnicornAdapter;

impl UnicornAdapter {
    pub const fn name(self) -> &'static str {
        "Unicorn"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_any(
            input,
            &[
                FileEvidence::parse("*.szs"),
                FileEvidence::parse("Data\\*.szs"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        run_all_strategies(vec![
            Box::new(move || strategy_plain(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || strategy_embed(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn strategy_plain(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(INSERT_SIG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let window = range.bytes.len().min(X64_MAX_REL_ADDR);
        if let Some(offset) = pat.find(&range.bytes[..window]) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config: HookConfig::unicorn(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn strategy_embed(input: &dyn ScanInput) -> DiscoveryResult {
    match strategy_embed_scenario(input) {
        DiscoveryResult::Found(mut candidates) => {
            if let DiscoveryResult::Found(mut other) = strategy_embed_other(input) {
                candidates.append(&mut other);
            }
            DiscoveryResult::Found(candidates)
        }
        other => other,
    }
}

fn strategy_embed_scenario(input: &dyn ScanInput) -> DiscoveryResult {
    const TEXT_OFFSET_DISP_OFFSET: usize = 2;
    let before_pat = BytePattern::must_parse(SIG_UNICORN_EMBED_BEFORE);
    let after_pat = BytePattern::must_parse(SIG_UNICORN_EMBED_AFTER);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(before_off) = before_pat.find(&range.bytes) else {
            continue;
        };
        let Some(before_addr) = range.base.checked_add(before_off) else {
            continue;
        };

        let Some(offset_start) = before_off.checked_add(TEXT_OFFSET_DISP_OFFSET) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(offset_end) = offset_start.checked_add(4) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(offset_bytes) = range.bytes.get(offset_start..offset_end) else {
            return DiscoveryResult::NoMatch;
        };
        let text_offset =
            u32::from_le_bytes(offset_bytes.try_into().expect("4-byte slice")) as usize;

        let window_end = before_off
            .saturating_add(UNICORN_AFTER_SEARCH_WINDOW)
            .saturating_add(after_pat.len())
            .min(range.bytes.len());
        let Some(window) = range.bytes.get(before_off..window_end) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(after_rel) = after_pat.find(window) else {
            return DiscoveryResult::NoMatch;
        };
        if after_rel > UNICORN_AFTER_SEARCH_WINDOW {
            return DiscoveryResult::NoMatch;
        }
        let Some(after_addr) = before_addr.checked_add(after_rel) else {
            return DiscoveryResult::NoMatch;
        };

        TEXT_OFFSET.store(text_offset, Ordering::Relaxed);
        return DiscoveryResult::Found(vec![
            HookCandidate {
                address: before_addr,
                config: HookConfig::embed_unicorn_before(),
            },
            HookCandidate {
                address: after_addr,
                config: HookConfig::embed_unicorn_after(),
            },
        ]);
    }
    DiscoveryResult::NoMatch
}

fn strategy_embed_other(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_UNICORN_OTHER);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(match_addr) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address: func_addr,
            config: HookConfig::embed_unicorn_other(),
        }]);
    }
    DiscoveryResult::NoMatch
}

super::impl_engine_adapter!(UnicornAdapter);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UnicornAnesenAdapter;

impl UnicornAnesenAdapter {
    pub const fn name(self) -> &'static str {
        "Unicorn_Anesen"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("BGM"),
                FileEvidence::parse("DATA"),
                FileEvidence::parse("MGD"),
                FileEvidence::parse("MSD"),
                FileEvidence::parse("SE"),
                FileEvidence::parse("VOICE"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(ANESEN_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = super::config::resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::unicorn_anesen(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(UnicornAnesenAdapter);

#[cfg(test)]
#[path = "../../tests/unit/engine/unicorn.rs"]
mod tests;
