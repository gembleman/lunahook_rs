use std::sync::Mutex;

use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    EngineAdapter, ScanInput, process_basename,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_char_replacer_utf16};
use crate::params::{HookParam, HookType};

pub const FILE_EVIDENCE: &str = "ShinyDays.exe";

const SIG: &str = "ff 83 70 03 00 00 33 f6 c6 84 24 90 02 00 00 02";

const ADDR_OFFSET: usize = 8;

fn read_u32(addr: usize) -> usize {
    crate::engine::safe_read::u32(addr).unwrap_or(0) as usize
}

fn read_mem(addr: usize, len: usize) -> Vec<u8> {
    if addr == 0 || len == 0 {
        return Vec::new();
    }
    crate::engine::safe_read::bytes(addr, len.min(64 * 1024)).unwrap_or_default()
}

fn read_text_union_w(tu: usize) -> Vec<u8> {
    if tu == 0 {
        return Vec::new();
    }
    let size = read_u32(tu + 0x10);
    let capacity = read_u32(tu + 0x14);
    let text_addr = if capacity < 8 { tu } else { read_u32(tu) };

    read_mem(text_addr, size.saturating_mul(2))
}

static QUEUE: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn wide_tag_bytes(tag: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(0x18);
    for unit in tag.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.push(0);
    out.push(0);
    out
}

pub fn shinydays_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(fun_str) = (unsafe { context.read_stack_slot(0x13) }) else {
        return;
    };
    let esi = unsafe { context.read_stack_slot(0x1C) }.unwrap_or(0);
    let edi = unsafe { context.read_stack_slot(0x1D) }.unwrap_or(0);
    let tag = read_mem(fun_str, 0x18);
    if tag == wide_tag_bytes("[PlayVoice]")[..] {
        if let Ok(queue) = QUEUE.lock() {
            buffer.assign_bytes(&queue.clone());
        }
    } else if tag == wide_tag_bytes("[PrintText]")[..] && esi != 0 && esi <= edi {
        let payload = read_text_union_w(esi.wrapping_add(0x3C));
        if let Ok(mut queue) = QUEUE.lock() {
            *queue = payload.clone();
        }
        buffer.assign_bytes(&payload);
    }
}

impl HookConfig {
    pub fn shinydays() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ShinyDays",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(shinydays_filter),
            text_fun: Some(shinydays_text_fun),
            line_separator: &[],
        }
    }
}

pub fn shinydays_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_char_replacer_utf16(buffer, &['\\' as u16, 'n' as u16], '\n' as u16);
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ShinydaysAdapter;

impl ShinydaysAdapter {
    pub const fn name(self) -> &'static str {
        "ShinyDaysGame"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse(FILE_EVIDENCE).matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = sig.find(&range.bytes) {
                let Some(base) = range.base.checked_add(offset + ADDR_OFFSET) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: base,
                    config: HookConfig::shinydays(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

impl EngineAdapter for ShinydaysAdapter {
    type Candidate = HookCandidate;

    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn is_engine_certain(&self) -> bool {
        (*self).is_engine_certain()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn detect_with_scan(&self, input: &dyn ScanInput) -> Option<DetectionResult> {
        super::require_arch!(input, Architecture::X86, DetectionResult, option);
        let process = input.process_name()?;
        let basename = process_basename(process).to_ascii_lowercase();
        if basename.contains("shinydays") || basename.starts_with("shinyd~") {
            Some(DetectionResult::Match)
        } else {
            None
        }
    }

    fn discover(&self, input: &dyn ScanInput) -> DiscoveryResult {
        (*self).discover(input)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/shinydays.rs"]
mod tests;
