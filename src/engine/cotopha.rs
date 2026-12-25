use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    CALLER_SEARCH_SIZE, MEMORY_PADDING_OFFSET, find_enclosing_aligned_function,
    find_multi_caller_address,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::install::{DynamicHookContext, TriggerOutcome, TriggerRearmPolicy, arm_trigger};
use crate::params::{HookParam, HookType};
use crate::sync::LockExt;

pub const COTOPHA_FILES: &[&str] = &["*.noa", "data/*.noa"];

pub const TEXTMETRICS_MODULE: &str = "gdi32.dll";
pub const TEXTMETRICS_SYMBOL: &str = "GetTextMetricsA";

pub const MAIN_MODULE: &str = "";
pub const ESL_HEAP_FREE_SYMBOL: &str = "eslHeapFree";
pub const ESL_HEAP_GET_LENGTH_SYMBOL: &str = "eslHeapGetLength";

const COTOPHA_HOOK1_SIGS: [u32; 3] = [0x00ec_8b55, 0x00dc_8b53, 0x0000_a164];

const INT3_PADDING_LEN: usize = 1;

pub const COTOPHA_HOOK4_SIG: &str = "cc 55 8b ec 51 53 56 57 8b 7d 08 33 f6 8b d9 85 ff 74 0d";

pub const COTOPHA_HOOK3_SIG: &str = "8b 75 b8 8b ce 50 c6 45 fc 01 e8";

pub const COTOPHA_HOOK5_SIG: &str = "8b 45 ?? 0f b7 50 ?? b8 41 00 00 00 66 3b d0 66 b8 5a 00 1b c9 41 66 3b c2 1b c0 40 85 c8 75 ?? b8 61 00 00 00 66 3b d0 66 b8 7a 00 1b c9 41 66 3b c2 1b c0 40 85 c8";

pub const COTOPHA_HOOK5_CHECK1: &str = "66 90 40 66 83 3c 42 00 75 ??";

pub const COTOPHA_HOOK5_CHECK2: &str = "8d 45 f4";

pub fn cotopha_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    if buffer.len() < 2 {
        buffer.clear();
        return;
    }

    let text = buffer.as_utf16();
    if text.is_empty() || text[0] != b'\\' as u16 {
        buffer.clear();
        return;
    }

    let mut out: Vec<u16> = Vec::with_capacity(text.len());
    let mut i = 0;

    while i < text.len() {
        if text[i] != b'\\' as u16 {
            out.push(text[i]);
            i += 1;
        } else {
            i += 1;
            if i >= text.len() {
                break;
            }
            let cmd = text[i];
            if cmd == b'r' as u16 {
                i += 1;
                while i + 1 < text.len() {
                    i += 1;
                    if text[i] == b':' as u16 || text[i] == b';' as u16 {
                        break;
                    }
                    out.push(text[i]);
                }
            } else if cmd == b'n' as u16 && !out.is_empty() {
                out.push(b' ' as u16);
            }

            while i + 1 < text.len() && text[i + 1] != b':' as u16 {
                i += 1;
            }
            if i + 1 < text.len() && text[i + 1] == b':' as u16 {
                i += 2;
            } else {
                i += 1;
            }
        }
    }

    if !out.is_empty() {
        out.push(b' ' as u16);
    }

    buffer.assign_utf16(&out);
}

const ROLE_SCENARIO: usize = 1;
const ROLE_NAME: usize = 2;
const ROLE_OTHER: usize = 3;

const NAME_OPEN: u16 = 0x3010;
const NAME_CLOSE: u16 = 0x3011;

const HOOK1_TIMESTAMP: &[u16] = &[
    0x002d, 0x002d, 0x002d, 0x002d, 0x002f, 0x002d, 0x002d, 0x002f, 0x002d, 0x002d, 0x0020, 0x002d,
    0x002d, 0x003a, 0x002d, 0x002d,
];

const SMALL_ARGUMENT_LIMIT: usize = 0x100;

const MOV_ECX_EDI: u16 = 0xcf8b;

const CALL_DWORD_EDX: u16 = 0x52ff;

const MAX_TEXT_UNITS: usize = crate::protocol::TEXT_BUFFER_SIZE / 2;

static ESL_HEAP_GET_LENGTH: AtomicUsize = AtomicUsize::new(0);

type EslHeapGetLength = unsafe extern "C" fn(usize, usize) -> i32;

static TEXT_SIZE: AtomicUsize = AtomicUsize::new(0);

static ATTACHED_CALLERS: LazyLock<Mutex<HashSet<usize>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

fn stack_slot(context: &HookContext, index: usize) -> usize {
    unsafe { context.read_stack_slot(index) }.unwrap_or(0)
}

fn is_very_old_caller(retaddr: usize) -> bool {
    const CALL_BEFORE_RETURN: usize = 5;
    let Some(call_site) = retaddr.checked_sub(CALL_BEFORE_RETURN) else {
        return false;
    };
    crate::engine::safe_read::u16(retaddr) == Some(MOV_ECX_EDI)
        && crate::engine::safe_read::u16(call_site) == Some(CALL_DWORD_EDX)
}

fn is_new_build_call(context: &HookContext) -> bool {
    stack_slot(context, 2) < SMALL_ARGUMENT_LIMIT
}

fn is_old_build_call(context: &HookContext, retaddr: usize) -> bool {
    stack_slot(context, 3) < SMALL_ARGUMENT_LIMIT || is_very_old_caller(retaddr)
}

pub fn cotopha_hook1_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    TEXT_SIZE.store(0, Ordering::Relaxed);
    let text = crate::engine::safe_read::wide_string(stack_slot(context, 1), MAX_TEXT_UNITS);
    if text.is_empty() || text == HOOK1_TIMESTAMP {
        return;
    }
    TEXT_SIZE.store(text.len(), Ordering::Relaxed);

    let retaddr = stack_slot(context, 0);

    let mut role = ROLE_OTHER;
    if is_new_build_call(context) {
        role = ROLE_SCENARIO;
        if text.first() == Some(&NAME_OPEN) && text.last() == Some(&NAME_CLOSE) {
            role = ROLE_NAME;
        }
    } else if is_old_build_call(context, retaddr) {
        role = if stack_slot(context, 5) == 0 {
            ROLE_NAME
        } else {
            ROLE_SCENARIO
        };
    }
    *split = Some(role);

    buffer.assign_utf16(&text);
}

fn attach_caller_target(context: &HookContext) -> Option<usize> {
    let text_ptr = stack_slot(context, 1);
    let text = crate::engine::safe_read::wide_string(text_ptr, MAX_TEXT_UNITS);
    if text.is_empty() || text == HOOK1_TIMESTAMP {
        return None;
    }

    const NEW_BUILD_TEXT_SLOT: usize = 13;
    const NEW_BUILD_CALLER_SLOT: usize = 12;
    const OLD_BUILD_TEXT_SLOT: usize = 14;
    const OLD_BUILD_CALLER_SLOT: usize = 13;
    if text_ptr == stack_slot(context, NEW_BUILD_TEXT_SLOT) {
        Some(stack_slot(context, NEW_BUILD_CALLER_SLOT))
    } else if text_ptr == stack_slot(context, OLD_BUILD_TEXT_SLOT) {
        Some(stack_slot(context, OLD_BUILD_CALLER_SLOT))
    } else {
        None
    }
}

fn mark_attach_caller(addr: usize) -> bool {
    ATTACHED_CALLERS.lock_ignore_poison().insert(addr)
}

fn cotopha_hook1_attach_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    let Some(addr) = attach_caller_target(context.hook()) else {
        return TriggerOutcome::Miss;
    };

    if mark_attach_caller(addr) {
        arm_trigger(
            addr,
            TriggerRearmPolicy::Always,
            cotopha_hook_after_caller_trigger,
        );
        context.install(HookCandidate {
            address: addr,
            config: HookConfig::cotopha_attach_caller(),
        });
    }

    TriggerOutcome::Matched
}

fn apply_text_size_to_eax(context: &mut HookContext) {
    let size = TEXT_SIZE.load(Ordering::Relaxed);
    if size != 0 {
        crate::install::set_register(context, Register::Eax, size);
    }
}

fn cotopha_hook_after_caller_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    apply_text_size_to_eax(context.hook());
    TriggerOutcome::Matched
}

pub fn arm_cotopha_hook1_trigger(address: usize) {
    arm_trigger(
        address,
        TriggerRearmPolicy::Always,
        cotopha_hook1_attach_trigger,
    );
}

pub fn cotopha_hook2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let get_length = ESL_HEAP_GET_LENGTH.load(Ordering::Relaxed);
    if get_length == 0 {
        return;
    }
    let block = stack_slot(context, 2);
    if block == 0 {
        return;
    }
    let get_length: EslHeapGetLength =
        unsafe { std::mem::transmute::<usize, EslHeapGetLength>(get_length) };
    let length = unsafe { get_length(stack_slot(context, 1), block) };
    let units = usize::try_from(length).unwrap_or(0) / 2;

    let text = crate::engine::safe_read::wide_string(block, units.min(MAX_TEXT_UNITS));
    buffer.assign_utf16(&text);
}

impl HookConfig {
    pub fn cotopha_hook1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Cotopha",
            hook_type: HookType::CODEC_UTF16
                | HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Ebp),
                indirect: None,
            }),
            filter: None,
            text_fun: Some(cotopha_hook1_text_fun),
            line_separator: &[],
        }
    }

    pub fn cotopha_hook2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Cotopha2",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(cotopha_filter),
            text_fun: Some(cotopha_hook2_text_fun),
            line_separator: &[],
        }
    }

    pub fn cotopha_hook4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Cotopha4",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(cotopha_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn cotopha_hook3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Cotopha3_EWideString",
            hook_type: HookType::CODEC_UTF16
                | HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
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

    pub fn cotopha_hook5() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Cotopha5",
            hook_type: HookType::CODEC_UTF16
                | HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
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

    pub fn cotopha_attach_caller() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Cotopha attachCaller",
            hook_type: HookType::HOOK_EMPTY,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CotophaAdapter;

impl CotophaAdapter {
    pub const fn name(self) -> &'static str {
        "Cotopha"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::FileAny(COTOPHA_FILES), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_full(input, None, None, None)
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        textmetrics: Option<usize>,
        esl_heap_free: Option<usize>,
        esl_heap_get_length: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let primary = super::config::first_success(IntoIterator::into_iter(vec![
            Box::new(move || {
                super::config::run_all_strategies(IntoIterator::into_iter(vec![
                    Box::new(move || hook4(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(move || hook3(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                ]))
            }) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || hook2(esl_heap_free, esl_heap_get_length))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || hook5(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ]));

        super::config::run_all_strategies(IntoIterator::into_iter(vec![
            Box::new(move || hook1(input, textmetrics)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || primary) as Box<dyn FnOnce() -> DiscoveryResult>,
        ]))
    }
}

fn hook1(input: &dyn ScanInput, textmetrics: Option<usize>) -> DiscoveryResult {
    let Some(textmetrics) = textmetrics else {
        return DiscoveryResult::NoMatch;
    };
    for range in input.ranges().iter().filter(|range| range.executable) {
        let Some(address) = find_multi_caller_address(
            (range, input.readable_main_ranges()),
            Architecture::X86,
            textmetrics,
            &COTOPHA_HOOK1_SIGS,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ) else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::cotopha_hook1(),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn hook2(esl_heap_free: Option<usize>, esl_heap_get_length: Option<usize>) -> DiscoveryResult {
    let (Some(free), Some(get_length)) = (esl_heap_free, esl_heap_get_length) else {
        return DiscoveryResult::NoMatch;
    };
    if free == 0 || get_length == 0 {
        return DiscoveryResult::NoMatch;
    }
    ESL_HEAP_GET_LENGTH.store(get_length, Ordering::Relaxed);
    DiscoveryResult::Found(vec![HookCandidate {
        address: free,
        config: HookConfig::cotopha_hook2(),
    }])
}

fn hook3(input: &dyn ScanInput) -> DiscoveryResult {
    let pattern = BytePattern::must_parse(COTOPHA_HOOK3_SIG);
    for range in input.ranges() {
        if let Some(offset) = pattern.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::cotopha_hook3(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn hook4(input: &dyn ScanInput) -> DiscoveryResult {
    let pattern = BytePattern::must_parse(COTOPHA_HOOK4_SIG);
    for range in input.ranges() {
        if let Some(offset) = pattern.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset + INT3_PADDING_LEN,
                config: HookConfig::cotopha_hook4(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn hook5(input: &dyn ScanInput) -> DiscoveryResult {
    let pat5 = BytePattern::must_parse(COTOPHA_HOOK5_SIG);
    let pat5_chk1 = BytePattern::must_parse(COTOPHA_HOOK5_CHECK1);
    let pat5_chk2 = BytePattern::must_parse(COTOPHA_HOOK5_CHECK2);

    for range in input.ranges() {
        let Some(offset) = pat5.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base + offset;
        let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, 0x1000) else {
            continue;
        };
        let func_off = func_addr.saturating_sub(range.base);
        let sub_len = 0x100.min(range.bytes.len().saturating_sub(func_off));
        let sub_slice: &[u8] = &range.bytes[func_off..func_off + sub_len];

        if let Some(chk1_off) = pat5_chk1.find(sub_slice)
            && pat5_chk2.find(&sub_slice[..chk1_off]).is_some()
        {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: func_addr,
                config: HookConfig::cotopha_hook5(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}
#[cfg(test)]
#[path = "../../tests/unit/engine/cotopha.rs"]
mod tests;
