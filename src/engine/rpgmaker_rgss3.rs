use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

use super::check::{CheckBy, check};
use super::config::{
    EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::embed_restore::RestoreSlot;
use super::scan::{
    CALLER_SEARCH_SIZE, MAX_FUNCTION_SIZE, MEMORY_PADDING_OFFSET, find_caller_address_after_int3,
    find_enclosing_aligned_function, find_near_call_address,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

pub const GLYPH_W_MODULE: &str = "gdi32.dll";
pub const GLYPH_W_SYMBOL: &str = "GetGlyphOutlineW";

const SIG_RGSS3_SCENARIO: &str = "8b 54 24 24 8b 02 8b c8 83 c4 0c 81 e1 00 20 00 00";

const SIG_RGSS3_CHOICE: &str = "89 45 fc 8b 4d fc 8b 51 10 89 55 e8 8b 45 e8";

const ARG_TYPE_OFFSET: usize = 0;
const ARG_SIZE_OFFSET: usize = std::mem::size_of::<usize>() * 2;
const ARG_TEXT_OFFSET: usize = std::mem::size_of::<usize>() * 3;

const ARG_RESTORE_LEN: usize = std::mem::size_of::<usize>() * 2;

const ARG_MAX_SIZE: usize = 1500;

const CHOICE_ARG_TEXT_OFFSET: usize = std::mem::size_of::<usize>() * 3;

const CHOICE_TEXT_MAX: usize = 4096;

const FIRST_SECTION_OFFSET: usize = 0x1000;

const RGSS3_ROLE_OTHER: usize = 3;

impl HookConfig {
    fn embed_rgss3_extraction() -> ExtractionSpec {
        ExtractionSpec::new(
            ExtractionSource::BaseOffset(0),
            SourceEncoding::Utf16,
            Indirection::Direct,
        )
    }

    pub fn embed_rgss3_before() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedRGSS3",
            hook_type: HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::EMBED_ABLE
                | HookType::NO_CONTEXT,
            extraction: Self::embed_rgss3_extraction(),
            split: None,
            filter: None,
            text_fun: Some(rgss3_hook_before),
            line_separator: &[],
        }
    }

    pub fn embed_rgss3_after() -> Self {
        Self {
            name: "EmbedRGSS3",
            text_fun: Some(rgss3_hook_after),
            ..Self::embed_rgss3_before()
        }
    }

    pub fn embed_rgss3_choice() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedRGSS3Choice",
            hook_type: HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::EMBED_ABLE
                | HookType::NO_CONTEXT,
            extraction: Self::embed_rgss3_extraction(),
            split: None,
            filter: None,
            text_fun: Some(rgss3_choice_hook_before),
            line_separator: &[],
        }
    }

    pub fn embed_rgss3_other() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedRGSS3Other",
            hook_type: HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::EMBED_ABLE
                | HookType::NO_CONTEXT,
            extraction: Self::embed_rgss3_extraction(),
            split: None,
            filter: None,
            text_fun: Some(rgss3_other_hook_before),
            line_separator: &[],
        }
    }
}

fn is_trim_unit(unit: u16) -> bool {
    const IDEOGRAPHIC_SPACE: u16 = 0x3000;
    unit <= 127 || unit == IDEOGRAPHIC_SPACE
}

fn trim_rgss3(text: &[u16]) -> (Vec<u16>, Vec<u16>, Vec<u16>) {
    if text.is_empty() {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let first_trim = is_trim_unit(text[0]);
    let last_trim = is_trim_unit(text[text.len() - 1]);
    if !first_trim && !last_trim {
        return (Vec::new(), text.to_vec(), Vec::new());
    }

    let mut prefix: Vec<u16> = Vec::new();
    let mut rest = text;
    if first_trim {
        let mut pos = 1usize;
        while pos < rest.len() && is_trim_unit(rest[pos]) {
            pos += 1;
        }
        prefix = rest[..pos].to_vec();
        rest = &rest[pos..];
    }

    let mut suffix: Vec<u16> = Vec::new();
    if !rest.is_empty() && is_trim_unit(rest[rest.len() - 1]) {
        let mut pos: isize = rest.len() as isize - 2;
        while pos >= 0 && is_trim_unit(rest[pos as usize]) {
            pos -= 1;
        }
        let start = (pos + 1) as usize;
        suffix = rest[start..].to_vec();
        rest = &rest[..start];
    }

    (prefix, rest.to_vec(), suffix)
}

static RGSS3_TRANSLATED_TEXTS: LazyLock<Mutex<HashSet<Vec<u16>>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

fn rgss3_text_known(core: &[u16]) -> bool {
    RGSS3_TRANSLATED_TEXTS
        .lock()
        .map(|set| set.contains(core))
        .unwrap_or(false)
}

fn rgss3_remember_translation(core: &[u16]) {
    let Ok(mut set) = RGSS3_TRANSLATED_TEXTS.lock() else {
        return;
    };
    set.insert(core.to_vec());
    let (_, trimmed_core, _) = trim_rgss3(core);
    set.insert(trimmed_core);
}

fn read_hook_argument(arg_address: usize) -> Option<Vec<u8>> {
    if arg_address == 0 {
        return None;
    }
    let type_addr = arg_address.checked_add(ARG_TYPE_OFFSET)?;
    let type_ptr = crate::engine::safe_read::usize(type_addr)?;
    if type_ptr == 0 {
        return None;
    }
    let type_value = crate::engine::safe_read::u32(type_ptr)?;
    if type_value == 0 {
        return None;
    }

    let size_addr = arg_address.checked_add(ARG_SIZE_OFFSET)?;
    let size = crate::engine::safe_read::usize(size_addr)?;
    if size == 0 || size >= ARG_MAX_SIZE {
        return None;
    }

    let text_addr = arg_address.checked_add(ARG_TEXT_OFFSET)?;
    let text_ptr = crate::engine::safe_read::usize(text_addr)?;
    if text_ptr == 0 {
        return None;
    }
    let text = crate::engine::safe_read::c_string(text_ptr, size + 1);
    if text.len() != size || text.first() == Some(&0) {
        return None;
    }
    if all_ascii_bytes(&text) {
        return None;
    }
    Some(text)
}

fn utf8_bytes_to_utf16(bytes: &[u8]) -> Vec<u16> {
    String::from_utf8_lossy(bytes).encode_utf16().collect()
}

fn decode_translated_units(translated: &[u8]) -> Vec<u16> {
    translated
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&unit| unit != 0)
        .collect()
}

struct RgssTrimmedArgument {
    arg_address: usize,
    prefix: Vec<u16>,
    core: Vec<u16>,
    suffix: Vec<u16>,
}

fn rgss3_trimmed_argument(context: &HookContext) -> Option<RgssTrimmedArgument> {
    let arg_address = unsafe { context.read_stack_slot(0) }?;
    let text_bytes = read_hook_argument(arg_address)?;
    let wide = utf8_bytes_to_utf16(&text_bytes);
    let (prefix, core, suffix) = trim_rgss3(&wide);
    if core.is_empty() || rgss3_text_known(&core) {
        return None;
    }
    Some(RgssTrimmedArgument {
        arg_address,
        prefix,
        core,
        suffix,
    })
}

pub fn rgss3_hook_before(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(argument) = rgss3_trimmed_argument(context) else {
        return;
    };
    buffer.assign_utf16(&argument.core);
}

pub fn rgss3_hook_after(
    _context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    RGSS3_RESTORE.restore();
}

static RGSS3_RESTORE: RestoreSlot = RestoreSlot::new();

pub(crate) fn rgss3_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let argument = rgss3_trimmed_argument(context)?;

    let new_units = decode_translated_units(translated);
    if new_units == argument.core {
        return None;
    }
    rgss3_remember_translation(&new_units);

    let mut full = argument.prefix;
    full.extend_from_slice(&new_units);
    full.extend_from_slice(&argument.suffix);
    let new_text = String::from_utf16_lossy(&full).into_bytes();

    let size_addr = argument.arg_address.checked_add(ARG_SIZE_OFFSET)?;
    let text_addr = argument.arg_address.checked_add(ARG_TEXT_OFFSET)?;
    if !RGSS3_RESTORE.save(size_addr, ARG_RESTORE_LEN) {
        return None;
    }

    let mut text_buffer = new_text.clone();
    text_buffer.push(0);
    Some(EmbedWrite {
        ops: vec![
            EmbedOp::InPlace {
                address: size_addr,
                bytes: new_text.len().to_ne_bytes().to_vec(),
            },
            EmbedOp::PointerToMemory {
                slot_address: text_addr,
                buffer: text_buffer,
            },
        ],
    })
}

fn read_choice_argument(arg_address: usize) -> Option<(usize, Vec<u8>)> {
    if arg_address == 0 {
        return None;
    }
    let text_field_addr = arg_address.checked_add(CHOICE_ARG_TEXT_OFFSET)?;
    let text_addr = crate::engine::safe_read::usize(text_field_addr)?;
    if text_addr == 0 {
        return None;
    }
    let text = crate::engine::safe_read::c_string(text_addr, CHOICE_TEXT_MAX);
    if text.is_empty() {
        return None;
    }
    Some((text_addr, text))
}

pub fn rgss3_choice_hook_before(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    *split = Some(RGSS3_ROLE_OTHER);
    let Some(arg_address) = (unsafe { context.read_stack_slot(2) }) else {
        return;
    };
    let Some((_text_addr, text)) = read_choice_argument(arg_address) else {
        return;
    };
    buffer.assign_utf16(&utf8_bytes_to_utf16(&text));
}

pub(crate) fn rgss3_choice_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let arg_address = unsafe { context.read_stack_slot(2) }?;
    let (text_addr, old_text) = read_choice_argument(arg_address)?;

    let new_units = decode_translated_units(translated);
    let old_units = utf8_bytes_to_utf16(&old_text);
    if new_units == old_units {
        return None;
    }

    let mut new_text = String::from_utf16_lossy(&new_units).into_bytes();
    if new_text.len() > old_text.len() {
        new_text.truncate(old_text.len());
    }
    new_text.push(0);
    Some(EmbedWrite::in_place(text_addr, new_text))
}

static RGSS3_CHOICE_FUNCTION_ADDRESS: AtomicUsize = AtomicUsize::new(0);

const CHOICE_FUNCTION_SPAN: usize = 0xff;

fn rgss3_other_retaddr_in_choice_function(retaddr: usize) -> bool {
    let function_address = RGSS3_CHOICE_FUNCTION_ADDRESS.load(Ordering::Relaxed);
    retaddr > function_address && retaddr - function_address < CHOICE_FUNCTION_SPAN
}

const RGSS3_OTHER_TEXT_MAX_UNITS: usize = 4096;

fn read_rgss3_other_text(text_addr: usize) -> Option<Vec<u16>> {
    if text_addr == 0 {
        return None;
    }
    let first_unit = crate::engine::safe_read::u16(text_addr)?;
    if first_unit == 0 {
        return None;
    }
    let text = crate::engine::safe_read::wide_string(text_addr, RGSS3_OTHER_TEXT_MAX_UNITS);
    if text.len() <= 1 {
        return None;
    }
    Some(text)
}

pub fn rgss3_other_hook_before(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    *split = Some(RGSS3_ROLE_OTHER);
    let Some(retaddr) = (unsafe { context.read_stack_slot(0) }) else {
        return;
    };
    if rgss3_other_retaddr_in_choice_function(retaddr) {
        return;
    }
    let Some(text_addr) = (unsafe { context.read_stack_slot(1) }) else {
        return;
    };
    let Some(text) = read_rgss3_other_text(text_addr) else {
        return;
    };
    buffer.assign_utf16(&text);
}

pub(crate) fn rgss3_other_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let retaddr = unsafe { context.read_stack_slot(0) }?;
    if rgss3_other_retaddr_in_choice_function(retaddr) {
        return None;
    }
    let text_addr = unsafe { context.read_stack_slot(1) }?;
    let old_units = read_rgss3_other_text(text_addr)?;

    let mut new_units = decode_translated_units(translated);
    if new_units == old_units {
        return None;
    }
    if new_units.len() > old_units.len() {
        new_units.truncate(old_units.len());
    }
    new_units.push(0);
    let bytes: Vec<u8> = new_units
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    Some(EmbedWrite::in_place(text_addr, bytes))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RpgMakerRgss3Adapter;

impl RpgMakerRgss3Adapter {
    pub const fn name(self) -> &'static str {
        "RPGMakerRGSS3"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(
            &CheckBy::FileAll(&["*.rgss3a", "System\\RGSS3*.dll"]),
            input,
        ) {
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
        glyph_w_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        strategy_rgss3(input, glyph_w_addr)
    }
}

fn range_is_rgss3_module(range: &ScanRange) -> bool {
    range.module().is_some_and(|full| {
        let name = full.rsplit(['\\', '/']).next().unwrap_or(full);
        crate::discovery::module_name_matches_glob(name, "RGSS3", ".dll")
    })
}

fn merged_rgss3_ranges(input: &dyn ScanInput) -> Vec<ScanRange> {
    let mut source: Vec<ScanRange> = input
        .ranges()
        .iter()
        .filter(|range| range_is_rgss3_module(range))
        .cloned()
        .collect();
    source.sort_by_key(|range| range.base);
    let Some(mut cursor) = source
        .iter()
        .find_map(|range| range.module_base())
        .map(|base| base.saturating_add(FIRST_SECTION_OFFSET))
        .or_else(|| source.first().map(|range| range.base))
    else {
        return Vec::new();
    };
    let mut merged: Vec<ScanRange> = Vec::new();
    for mut range in source {
        let Some(end) = range.base.checked_add(range.bytes.len()) else {
            break;
        };
        if end <= cursor {
            continue;
        }
        if range.base < cursor {
            let offset = cursor - range.base;
            range.bytes = range.bytes[offset..].to_vec().into();
            range.base = cursor;
        }
        if range.base != cursor || !range.executable {
            break;
        }
        cursor = range.base + range.bytes.len();
        if let Some(previous) = merged.last_mut() {
            std::sync::Arc::make_mut(&mut previous.bytes).extend_from_slice(&range.bytes);
        } else {
            merged.push(range);
        }
    }
    merged
}

fn strategy_scenario(input: &dyn ScanInput) -> DiscoveryResult {
    const CALL_INSTRUCTION_LEN: usize = 5;
    let pat = BytePattern::must_parse(SIG_RGSS3_SCENARIO);
    for range in merged_rgss3_ranges(input) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(match_addr) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(func_addr) =
            find_enclosing_aligned_function(&range, match_addr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };
        let Some(call_addr) = find_near_call_address(&range, Architecture::X86, func_addr, 0, 0)
        else {
            continue;
        };
        let Some(after_addr) = call_addr.checked_add(CALL_INSTRUCTION_LEN) else {
            continue;
        };
        return DiscoveryResult::Found(vec![
            HookCandidate {
                address: call_addr,
                config: HookConfig::embed_rgss3_before(),
            },
            HookCandidate {
                address: after_addr,
                config: HookConfig::embed_rgss3_after(),
            },
        ]);
    }
    DiscoveryResult::NoMatch
}

fn strategy_choice(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_RGSS3_CHOICE);
    for range in merged_rgss3_ranges(input) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(match_addr) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(func_addr) =
            find_enclosing_aligned_function(&range, match_addr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };
        RGSS3_CHOICE_FUNCTION_ADDRESS.store(func_addr, Ordering::Relaxed);
        return DiscoveryResult::Found(vec![HookCandidate {
            address: func_addr,
            config: HookConfig::embed_rgss3_choice(),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn strategy_other(input: &dyn ScanInput, glyph_w_addr: Option<usize>) -> DiscoveryResult {
    let Some(target) = glyph_w_addr else {
        return DiscoveryResult::NoMatch;
    };
    for range in merged_rgss3_ranges(input) {
        if let Some(addr) = find_caller_address_after_int3(
            (&range, input.readable_main_ranges()),
            Architecture::X86,
            target,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config: HookConfig::embed_rgss3_other(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn strategy_rgss3(input: &dyn ScanInput, glyph_w_addr: Option<usize>) -> DiscoveryResult {
    match strategy_scenario(input) {
        DiscoveryResult::Found(mut candidates) => {
            if let DiscoveryResult::Found(mut choice) = strategy_choice(input) {
                candidates.append(&mut choice);
            }
            if let DiscoveryResult::Found(mut other) = strategy_other(input, glyph_w_addr) {
                candidates.append(&mut other);
            }
            DiscoveryResult::Found(candidates)
        }
        other => other,
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RpgMakerRgss300Adapter;

impl RpgMakerRgss300Adapter {
    pub const fn name(self) -> &'static str {
        "RPGMakerRGSS300"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(
            &CheckBy::FileAny(&["System\\RGSS300.dll", "System\\RGSS301.dll"]),
            input,
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

impl HookConfig {
    fn rgss300_glyph_trigger() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "RGSS30x.dll",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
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
}

fn live_enclosing_aligned_function(return_address: usize) -> Option<usize> {
    let start = return_address.saturating_sub(MAX_FUNCTION_SIZE) & !0xf;
    let length = return_address.checked_sub(start)?.checked_add(0x10)?;
    let bytes = crate::engine::safe_read::bytes(start, length)?;
    let range = ScanRange::new(start, bytes, true)?;
    find_enclosing_aligned_function(&range, return_address, MAX_FUNCTION_SIZE)
}

fn rgss300_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    let stack = context.hook().stack as usize;
    let Some(return_address) = crate::engine::safe_read::usize(stack) else {
        return TriggerOutcome::Miss;
    };
    let Some(address) = live_enclosing_aligned_function(return_address) else {
        return TriggerOutcome::Miss;
    };
    context.install(HookCandidate {
        address,
        config: HookConfig::rgss300_glyph_trigger(),
    });
    TriggerOutcome::Matched
}

pub fn rgss300_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        GLYPH_W_MODULE,
        GLYPH_W_SYMBOL,
        TriggerRearmPolicy::OnMiss,
        rgss300_trigger,
    )
}

#[cfg(test)]
#[path = "../../tests/unit/engine/rpgmaker_rgss3.rs"]
mod tests;
