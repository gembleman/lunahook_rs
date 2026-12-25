use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;
use crate::text::TextReadOptions;

const SIG: &str = "F7 C2 00 00 FF 00 ?? ?? F7 C2 00 00 00 FF ?? ??";

pub fn willowsoft_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::Mutex;
    static LAST: Mutex<Option<Vec<u8>>> = Mutex::new(None);

    let bytes = buffer.as_bytes();
    if bytes.is_empty() || all_ascii_bytes(bytes) {
        buffer.clear();
        return;
    }

    let mut last = LAST.lock().expect("willowsoft filter mutex");
    if last.as_deref() == Some(bytes) {
        buffer.clear();
        return;
    }
    *last = Some(bytes.to_vec());

    let cleaned = re_sub_bytes(buffer.as_bytes(), r"(\x81\x40)*[\n\r](\x81\x40)*", "");
    buffer.assign_bytes(&cleaned);
}

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

pub fn willowsoft_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static USER_VALUE: AtomicUsize = AtomicUsize::new(0);

    let Some(src) = (unsafe { context.read_stack_slot(2) }) else {
        return;
    };
    if src == 0 {
        return;
    }
    let mut user_value = USER_VALUE.load(Ordering::Relaxed);
    if user_value == 0 {
        let bad = unsafe {
            windows_sys::Win32::System::Memory::IsBadReadPtr(src as *const core::ffi::c_void, 0x100)
                != 0
        };
        user_value = if bad { 1 } else { 2 };
        USER_VALUE.store(user_value, Ordering::Relaxed);
    }

    let ptr = if user_value == 2 {
        crate::engine::safe_read::usize(src).unwrap_or(0)
    } else {
        src
    };
    let bytes = read_cstr(ptr, 4096);
    buffer.assign_bytes(&bytes);
}

impl HookConfig {
    pub fn willowsoft() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "WillowSoft",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(willowsoft_filter),
            text_fun: Some(willowsoft_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WillowSoftAdapter;

impl WillowSoftAdapter {
    pub const fn name(self) -> &'static str {
        "WillowSoft"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Selene.dll").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) =
                    find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: function,
                    config: HookConfig::willowsoft(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(WillowSoftAdapter, certain = false);

#[cfg(test)]
#[path = "../../tests/unit/engine/willowsoft.rs"]
mod tests;
