use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

pub const DOLPHIN_EXE: &str = "Dolphin.exe";

pub const SIGNATURE: &str =
    "83 c4 04 eb 11 8b c1 81 e0 ff ff ff 3f 0f b6 80 ?? ?? ?? ?? 66 90 81 c6 01 00 00 00";

pub const ADDR_OFFSET: usize = 0xd;

pub const MEMORY_OFFSET: usize = 3;

pub static USER_VALUE: AtomicUsize = AtomicUsize::new(0);

static LAST_TEXT: Mutex<Option<usize>> = Mutex::new(None);

fn garbage_char(c: u8) -> bool {
    c == b' ' || c == b'.' || c == b'/' || c.is_ascii_digit() || (b'A'..=b'z').contains(&c)
}

pub fn vanillaware_garbage(text: &[u8]) -> bool {
    const MAX_LENGTH: usize = 16 * 1024;
    text.iter()
        .take(MAX_LENGTH)
        .take_while(|&&c| c != 0)
        .all(|&c| garbage_char(c))
}

pub fn vanillaware_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let (eax, ecx) = (context.eax, context.ecx);
    #[cfg(target_arch = "x86_64")]
    let (eax, ecx) = (context.rax, context.rcx);
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let (eax, ecx) = (0usize, 0usize);

    let user_value = USER_VALUE.load(std::sync::atomic::Ordering::Relaxed);
    let text_ptr = eax.wrapping_add(user_value);

    let Ok(range) = crate::discovery::readable_range(text_ptr, 16 * 1024) else {
        return;
    };
    let Ok(bytes) = range.read() else {
        return;
    };

    let mut last = LAST_TEXT.lock().expect("lasttext poisoned");
    if *last != Some(text_ptr)
        && bytes.first().is_some_and(|&b| b != 0)
        && !vanillaware_garbage(&bytes)
    {
        *last = Some(text_ptr);
        *split = Some(ecx);
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        buffer.assign_bytes(&bytes[..end]);
    }
}

impl HookConfig {
    pub fn vanillaware_gc() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Vanillaware GC",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: TextReadMode::NullTerminated {
                        max_units: 16 * 1024,
                    },
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(vanillaware_text_fun),
            line_separator: &[],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VanillawareGcAdapter;

impl VanillawareGcAdapter {
    pub const fn name(self) -> &'static str {
        "VanillawareGC"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::File(DOLPHIN_EXE), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pattern =
            BytePattern::parse(SIGNATURE).expect("VanillawareGC signature is a valid byte pattern");
        let mut candidates = Vec::new();
        for range in input.ranges() {
            scan_range(range, &pattern, &mut candidates);
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn scan_range(range: &ScanRange, pattern: &BytePattern, candidates: &mut Vec<HookCandidate>) {
    for offset in pattern.scan(&range.bytes) {
        let match_addr = range.base + offset;

        let disp_start = offset + ADDR_OFFSET + MEMORY_OFFSET;
        let Some(window) = range.bytes.get(disp_start..disp_start + 4) else {
            continue;
        };
        USER_VALUE.store(
            u32::from_le_bytes(window.try_into().expect("4 bytes")) as usize,
            std::sync::atomic::Ordering::Relaxed,
        );
        candidates.push(HookCandidate {
            address: match_addr + ADDR_OFFSET,
            config: HookConfig::vanillaware_gc(),
        });
    }
}

super::impl_engine_adapter!(VanillawareGcAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/vanillawaregc.rs"]
mod tests;
