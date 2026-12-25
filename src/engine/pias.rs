use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_funcstart;
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::dyncodec::CodepageConverter;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};
use std::sync::{Arc, LazyLock, Mutex};

pub const ARM1_FILES: &[&str] = &[
    "font.dat",
    "graph.dat",
    "sound.dat",
    "music.dat",
    "text.dat",
];

pub const ARM2_FILES: &[&str] = &["FONT0.dat", "graph.dat", "sound.dat", "text.dat"];

pub const RESOURCE_MARKER: &str = "PiAS";

pub const CHARSET_RESOURCE: &[u8] = include_bytes!("pias_charset.txt");

pub const H1_SIGNATURE: &str = "8b 45 ?? c1 e0 05 8b 4d ?? 8d 54 01 02 69 d2 80 02 00 00 8b 45 ?? 03 c2 8b 4d ?? 8d 14 c8 a1 ?? ?? ?? ?? c6 44 10 02 01";

pub const H2_SIGNATURE: &str = "8b 44 24 0c 83 ec ?? 85 c0 ?? ?? ?? ?? 75 ?? b8 ff 0f 00 00 ?? ?? ?? ?? 83 c4 ?? c3 8b 7c 24 ?? 8b 4c 24 ?? 8b c7 81 e1 ff ff 00 00 0f af c7 0f af c1 99 83 e2 07 03 c2 8b e8 c1 fd 03 83 ff 18 74 ?? 83 ff 08 75 ??";

const H1_BACK_RANGE: usize = 0x400;

static CHARSET: LazyLock<Mutex<Option<Arc<Vec<u16>>>>> = LazyLock::new(|| Mutex::new(None));

pub fn charset_table(convert: &dyn CodepageConverter) -> Vec<u16> {
    convert
        .to_wide(convert.get_acp(), CHARSET_RESOURCE)
        .unwrap_or_default()
}

pub fn ensure_charset(convert: &dyn CodepageConverter) -> Arc<Vec<u16>> {
    let mut guard = CHARSET.lock().expect("pias charset poisoned");
    if let Some(cached) = guard.as_ref() {
        return cached.clone();
    }
    let table = Arc::new(charset_table(convert));
    *guard = Some(table.clone());
    table
}

#[cfg(test)]
pub(crate) fn clear_charset() {
    *CHARSET.lock().expect("pias charset poisoned") = None;
}

pub fn pias_h1_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let stack1 = context.stack_slot_address(1);
    #[cfg(target_arch = "x86_64")]
    let stack1 = context.stack_slot_address(1);
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let stack1: Option<usize> = None;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let count = {
        unsafe { context.read_stack_slot(2) }
            .map(|v| v as u32 as usize)
            .unwrap_or(0)
    };
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let count = 0usize;

    let Some(stack1) = stack1 else { return };
    let table = CHARSET.lock().expect("pias charset poisoned").clone();
    let Some(table) = table else { return };
    let mut out: Vec<u16> = Vec::with_capacity(count);
    for i in 0..count {
        let Ok(range) = crate::discovery::readable_range(stack1 + i * 2, 2) else {
            break;
        };
        let Ok(bytes) = range.read() else {
            break;
        };
        let code = u16::from_le_bytes([bytes[0], bytes[1]]);
        out.push(*table.get(code as usize).unwrap_or(&0));
    }
    buffer.assign_utf16(&out);
}

pub fn pias_h2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(code) = (unsafe { context.read_stack_slot(1) }).map(|v| v as u16) else {
        return;
    };
    let table = CHARSET.lock().expect("pias charset poisoned").clone();
    let Some(table) = table else { return };
    let ch = table.get(code as usize).copied().unwrap_or(0);
    buffer.assign_utf16(&[ch]);
}

impl HookConfig {
    pub fn pias_h1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "PiAS",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: SourceEncoding::Utf16,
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
            text_fun: Some(pias_h1_text_fun),
            line_separator: &[],
        }
    }

    pub fn pias_h2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "PiAS",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(pias_h2_text_fun),
            line_separator: &[],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PiasAdapter;

impl PiasAdapter {
    pub const fn name(self) -> &'static str {
        "PiAS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check(&CheckBy::FileAll(ARM1_FILES), input)
            || check(&CheckBy::FileAll(ARM2_FILES), input)
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let h1_pattern = BytePattern::parse(H1_SIGNATURE).expect("PiAS h1 signature is valid");
        let h2_pattern = BytePattern::parse(H2_SIGNATURE).expect("PiAS h2 signature is valid");

        for range in input.ranges() {
            if let Some(candidate) = scan_h1(range, &h1_pattern) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }

        let mut candidates = Vec::new();
        for range in input.ranges() {
            scan_h2(range, &h2_pattern, &mut candidates);
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn scan_h1(range: &ScanRange, pattern: &BytePattern) -> Option<HookCandidate> {
    for offset in pattern.scan(&range.bytes) {
        let addr = range.base + offset;
        if let Some(func_start) = find_funcstart(range, addr, H1_BACK_RANGE) {
            return Some(HookCandidate {
                address: func_start,
                config: HookConfig::pias_h1(),
            });
        }
    }
    None
}

fn scan_h2(range: &ScanRange, pattern: &BytePattern, candidates: &mut Vec<HookCandidate>) {
    for offset in pattern.scan(&range.bytes) {
        candidates.push(HookCandidate {
            address: range.base + offset,
            config: HookConfig::pias_h2(),
        });
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

super::impl_engine_adapter!(PiasAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/pias.rs"]
mod tests;
