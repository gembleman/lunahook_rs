use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::{HookParam, HookType};
use crate::sync::LockExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub const DRAWTEXTEXW_MODULE: &str = "gdi32.dll";
pub const DRAWTEXTEXW_SYMBOL: &str = "DrawTextExW";
pub const GLYPH_W_MODULE: &str = "gdi32.dll";
pub const GLYPH_W_SYMBOL: &str = "GetGlyphOutlineW";

pub const GLYPH_TRIGGER_MIN_VERSION: u32 = 5;

pub const AGSPATCHA_SIG: &str = "8b 44 24 3c 55 e8 ?? ?? ?? ?? 83 c4 0c eb 1b";

pub fn systemaoi_special_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let utf16 = buffer.as_utf16();
    let s = String::from_utf16_lossy(&utf16);
    if let Some(pos) = s.find(['>', ']']) {
        let mut rest = &s[pos + 1..];
        if rest.starts_with('\u{3000}') || rest.starts_with(' ') {
            rest = &rest[rest.chars().next().map(|c| c.len_utf8()).unwrap_or(0)..];
        }
        let units: Vec<u16> = rest.encode_utf16().collect();
        buffer.assign_utf16(&units);
    }
}

const IDEOGRAPHIC_SPACE: u16 = 0x3000;
const SJIS_IDEOGRAPHIC_SPACE: [u8; 2] = [0x81, 0x40];
#[cfg(target_arch = "x86")]
const CALL_INDIRECT_OPCODE: u16 = 0x15ff;
#[cfg(target_arch = "x86")]
const CALL_REL32_OPCODE: u8 = 0xe8;

fn starts_with_sjis_ideographic_space(bytes: &[u8], pos: usize) -> bool {
    bytes
        .get(pos..)
        .is_some_and(|rest| rest.starts_with(&SJIS_IDEOGRAPHIC_SPACE))
}

pub(crate) fn systemaoi_ltrim_w(units: &[u16]) -> usize {
    const LEADING_TAG_BRACKETS: [(u16, u16); 2] =
        [(b'<' as u16, b'>' as u16), (b'[' as u16, b']' as u16)];
    let mut pos = 0usize;
    for (open, close) in LEADING_TAG_BRACKETS {
        while units.get(pos) == Some(&open) {
            if let Some(rel) = units[pos..].iter().position(|&unit| unit == close) {
                pos += rel + 1;
                if units.get(pos) == Some(&IDEOGRAPHIC_SPACE) {
                    pos += 1;
                }
            } else {
                break;
            }
        }
    }
    pos
}

pub(crate) fn systemaoi_w_rebuild(translated: &[u8], capacity: usize) -> Vec<u8> {
    let mut units = crate::engine::willplus_x86::translated_utf16(translated);
    units.truncate(capacity);
    let mut bytes = Vec::with_capacity((units.len() + 1) * 2);
    for unit in &units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

fn systemaoi_w_embed(arg: usize, translated: &[u8]) -> Option<EmbedWrite> {
    if arg == 0 || !crate::discovery::is_address_writable(arg) {
        return None;
    }
    let original = crate::engine::safe_read::wide_string(arg, 8 * 1024);
    if original.is_empty() {
        return None;
    }
    let start = systemaoi_ltrim_w(&original);
    if start >= original.len() {
        return None;
    }
    let address = arg.checked_add(start.checked_mul(2)?)?;
    let capacity = original.len() - start;
    let bytes = systemaoi_w_rebuild(translated, capacity);
    Some(EmbedWrite::in_place(address, bytes))
}

pub(crate) fn systemaoi_w_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let arg = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    systemaoi_w_embed(arg, translated)
}

pub(crate) fn systemaoi_ex_w_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let arg = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    systemaoi_w_embed(arg, translated)
}

pub(crate) fn systemaoi_ltrim_a(bytes: &[u8]) -> usize {
    const LEADING_TAG_BRACKETS: [(u8, u8); 2] = [(b'<', b'>'), (b'[', b']')];
    let view = crate::stringutils::mask_shiftjis_trail_bytes(bytes);
    let mut pos = 0usize;
    for (open, close) in LEADING_TAG_BRACKETS {
        while bytes.get(pos) == Some(&open) {
            if let Some(rel) = view[pos..].iter().position(|&byte| byte == close) {
                pos += rel + 1;
                if starts_with_sjis_ideographic_space(bytes, pos) {
                    pos += 2;
                }
            } else {
                break;
            }
        }
    }
    pos
}

pub(crate) fn systemaoi_a_rebuild(translated: &[u8], capacity: usize) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut bytes = translated[..translated.len().min(capacity)].to_vec();
    bytes.push(0);
    bytes
}

fn systemaoi_a_embed(arg: usize, translated: &[u8]) -> Option<EmbedWrite> {
    if arg == 0 || !crate::discovery::is_address_writable(arg) {
        return None;
    }
    let original = crate::engine::safe_read::c_string(arg, 8 * 1024);
    if original.is_empty() {
        return None;
    }
    let start = systemaoi_ltrim_a(&original);
    if start >= original.len() {
        return None;
    }
    let address = arg.checked_add(start)?;
    let capacity = original.len() - start;
    let bytes = systemaoi_a_rebuild(translated, capacity);
    Some(EmbedWrite::in_place(address, bytes))
}

pub(crate) fn systemaoi_a_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let arg = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    systemaoi_a_embed(arg, translated)
}

pub fn systemaoi_dynamic_text_fun(
    context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    *split = Some(0);
    let Some(arg1) = (unsafe { context.read_stack_slot(1) }) else {
        return;
    };
    if arg1 == 0 {
        return;
    }
    if hp.flags.contains(HookType::CODEC_UTF16) {
        let units = crate::engine::safe_read::wide_string(arg1, 8 * 1024);
        let Some(pos) = units
            .iter()
            .position(|&unit| unit == u16::from(b'>') || unit == u16::from(b']'))
        else {
            return;
        };
        let mut start = pos + 1;
        if units.get(start) == Some(&IDEOGRAPHIC_SPACE) {
            start += 1;
        }
        buffer.assign_utf16(&units[start..]);
    } else {
        let bytes = crate::engine::safe_read::c_string(arg1, 8 * 1024);
        let Some(pos) = crate::stringutils::mask_shiftjis_trail_bytes(&bytes)
            .iter()
            .position(|&byte| byte == b'>' || byte == b']')
        else {
            return;
        };
        let mut start = pos + 1;
        if starts_with_sjis_ideographic_space(&bytes, start) {
            start += 2;
        }
        buffer.assign_bytes(&bytes[start..]);
    }
}

impl HookConfig {
    pub fn systemaoi_w() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SystemAoiW",
            hook_type: HookType::CODEC_UTF16
                | HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(systemaoi_special_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn systemaoi_ex_w() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SystemAoiExW",
            hook_type: HookType::CODEC_UTF16 | HookType::EMBED_ABLE,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(systemaoi_special_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn systemaoi_a(dyna_sjis: bool) -> Self {
        let mut hook_type = HookType::USING_STRING | HookType::NO_CONTEXT | HookType::EMBED_ABLE;
        if dyna_sjis {
            hook_type |= HookType::EMBED_DYNA_SJIS;
        }
        Self {
            architecture: Architecture::X86,
            name: "SystemAoiA",
            hook_type,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn ags_patch_a() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AgsPatchA",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    #[cfg(target_arch = "x86")]
    fn systemaoi_dynamic(name: &'static str) -> Self {
        Self {
            architecture: Architecture::X86,
            name,
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(systemaoi_dynamic_text_fun),
            line_separator: &[],
        }
    }
}

#[cfg(target_arch = "x86")]
fn live_main_module_code_range() -> Option<(usize, usize)> {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
    if base == 0 {
        return None;
    }
    const PE_HEADER_SPAN: usize = 0x1000;
    crate::discovery::query_module_limits(
        base,
        PE_HEADER_SPAN,
        crate::discovery::PageProtection::Execute,
    )
    .ok()
}

#[cfg(target_arch = "x86")]
fn systemaoi_resolve_call_target(k: usize) -> Option<usize> {
    let field = crate::engine::safe_read::u32(k.wrapping_sub(4))? as usize;
    let short_jump =
        crate::engine::safe_read::u32(k.wrapping_sub(5))? == u32::from(CALL_REL32_OPCODE);
    Some(if short_jump {
        field.wrapping_add(k)
    } else {
        crate::engine::safe_read::usize(field).unwrap_or(0)
    })
}

#[cfg(target_arch = "x86")]
#[derive(Debug, Eq, PartialEq)]
enum SystemAoiScanResult {
    NotFound,
    ZeroAddress,
    Found(usize),
}

#[cfg(target_arch = "x86")]
fn systemaoi_scan_stack(esp: usize, low: usize, high: usize) -> SystemAoiScanResult {
    let stop = (esp & !0xffffusize).wrapping_add(0x10000);
    let mut i = esp;
    while i < stop {
        if let Some(k) = crate::engine::safe_read::usize(i)
            && k > low
            && k < high
            && let (Some(word), Some(byte)) = (
                crate::engine::safe_read::u16(k.wrapping_sub(6)),
                crate::engine::safe_read::u8(k.wrapping_sub(5)),
            )
            && (word == CALL_INDIRECT_OPCODE || byte == CALL_REL32_OPCODE)
        {
            return match systemaoi_resolve_call_target(k) {
                Some(0) | None => SystemAoiScanResult::ZeroAddress,
                Some(address) => SystemAoiScanResult::Found(address),
            };
        }
        i = i.wrapping_add(4);
    }
    SystemAoiScanResult::NotFound
}

#[cfg(target_arch = "x86")]
fn systemaoi_dynamic_scan(
    context: &mut DynamicHookContext<'_>,
    name: &'static str,
) -> TriggerOutcome {
    let Some((low, high)) = live_main_module_code_range() else {
        context.prevent_rearm();
        return TriggerOutcome::Miss;
    };
    let esp = context.hook().esp;
    match systemaoi_scan_stack(esp, low, high) {
        SystemAoiScanResult::NotFound => {
            context.prevent_rearm();
            TriggerOutcome::Miss
        }
        SystemAoiScanResult::ZeroAddress => TriggerOutcome::Miss,
        SystemAoiScanResult::Found(address) => {
            context.install(HookCandidate {
                address,
                config: HookConfig::systemaoi_dynamic(name),
            });
            TriggerOutcome::Matched
        }
    }
}

#[derive(Clone)]
struct SystemAoiTriggerState {
    done: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    addresses: Arc<Mutex<Vec<usize>>>,
}

impl SystemAoiTriggerState {
    fn new() -> Self {
        Self {
            done: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(false)),
            addresses: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn record(&self, address: usize) {
        let mut addresses = self.addresses.lock_ignore_poison();
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }

    fn complete(&self) {
        if self.done.swap(true, Ordering::AcqRel) {
            return;
        }
        let addresses = self.addresses.lock_ignore_poison().clone();
        for address in addresses {
            crate::install::disarm_trigger(address);
        }
    }
}

fn systemaoi_dynamic_trigger(
    context: &mut DynamicHookContext<'_>,
    state: &SystemAoiTriggerState,
    name: &'static str,
) -> TriggerOutcome {
    state.record(context.trigger_address());
    if state.done.load(Ordering::Acquire) {
        context.prevent_rearm();
        return TriggerOutcome::Miss;
    }
    if state.running.swap(true, Ordering::AcqRel) {
        return TriggerOutcome::Miss;
    }
    #[cfg(target_arch = "x86")]
    let outcome = systemaoi_dynamic_scan(context, name);
    #[cfg(not(target_arch = "x86"))]
    let outcome = {
        let _ = (context, name);
        TriggerOutcome::Miss
    };
    state.running.store(false, Ordering::Release);
    if outcome == TriggerOutcome::Matched {
        state.complete();
    }
    outcome
}

pub fn systemaoi_trigger_requests(version: u32) -> Vec<LiveTriggerRequest> {
    let state = SystemAoiTriggerState::new();
    let glyph_state = state.clone();
    let mut requests = vec![LiveTriggerRequest::new(
        DRAWTEXTEXW_MODULE,
        DRAWTEXTEXW_SYMBOL,
        TriggerRearmPolicy::OnMissOrInstallFailure,
        move |context| systemaoi_dynamic_trigger(context, &state, "SystemAoi"),
    )];
    if version >= GLYPH_TRIGGER_MIN_VERSION {
        requests.push(LiveTriggerRequest::new(
            GLYPH_W_MODULE,
            GLYPH_W_SYMBOL,
            TriggerRearmPolicy::OnMissOrInstallFailure,
            move |context| systemaoi_dynamic_trigger(context, &glyph_state, "SystemAoi2"),
        ));
    }
    requests
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SystemAoiAdapter;

impl SystemAoiAdapter {
    pub const fn name(self) -> &'static str {
        "SystemAoi"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("*.vfs")
    }

    pub fn required_exports() -> &'static [(&'static str, &'static str)] {
        &[
            ("Ags.dll", "_AgsSpriteCreateText@4"),
            ("Ags4.dll", "_AgsSpriteCreateText@4"),
            ("Ags5.dll", "_AgsSpriteCreateText@4"),
            ("Ags.dll", "_AgsSpriteCreateTextEx@4"),
            ("Ags4.dll", "_AgsSpriteCreateTextEx@4"),
            ("Ags5.dll", "_AgsSpriteCreateTextEx@4"),
        ]
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("*.vfs").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_full(input, None)
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        exports: Option<&dyn ExportInput>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();

        let pat = BytePattern::must_parse(AGSPATCHA_SIG);
        let mut agspatcha_hits = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    agspatcha_hits.push(addr);
                }
            }
        }
        let dyna_sjis = agspatcha_hits.is_empty();

        if let Some(exports) = exports {
            for exp in exports.exports() {
                if exp.module.eq_ignore_ascii_case("Ags.dll") {
                    if !exp.symbol.contains("AgsSpriteCreateTextEx")
                        && exp.symbol.contains("AgsSpriteCreateText")
                    {
                        candidates.push(HookCandidate {
                            address: exp.address,
                            config: HookConfig::systemaoi_a(dyna_sjis),
                        });
                    }
                } else if exp.symbol.contains("AgsSpriteCreateTextEx") {
                    candidates.push(HookCandidate {
                        address: exp.address,
                        config: HookConfig::systemaoi_ex_w(),
                    });
                } else if exp.symbol.contains("AgsSpriteCreateText") {
                    candidates.push(HookCandidate {
                        address: exp.address,
                        config: HookConfig::systemaoi_w(),
                    });
                }
            }
        }

        for addr in agspatcha_hits {
            candidates.push(HookCandidate {
                address: addr,
                config: HookConfig::ags_patch_a(),
            });
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/systemaoi.rs"]
mod tests;
