use super::check::FileEvidence;
use super::config::{
    AddressResolution, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig,
    Indirection, Register, SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const OLD_SIG: &str = "55 8B EC 8B 45 08 0F B6 08 81 F9";

const OLD_OFFSET: i64 = 8;

const NEW2_SIG: &str = "55 8B EC 83 EC 7C A1 ?? ?? ?? ?? 33 C5 89 45 FC E8";

const NEW1_SIG: &str = "55 8B EC 83 EC 78 A1 ?? ?? ?? ?? 33 C5 89 45 F8";

const REDCHERIS_SIG: &str = "8B 06 3D 3C 62 72 3E 75 10";

pub fn pal_ruby_remove(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let mut data = buffer.as_bytes().to_vec();
    for tag in *b"rcs" {
        data = remove_spans_keep_inner(&data, tag);
    }
    buffer.assign_vec(data);
}

fn remove_spans_keep_inner(data: &[u8], tag: u8) -> Vec<u8> {
    let open: Vec<u8> = vec![b'<', tag];
    let close: Vec<u8> = vec![b'<', b'/', tag, b'>'];
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    'outer: while i < data.len() {
        if data[i..].starts_with(&open)
            && let Some(gt) = data[i + 2..].iter().position(|&b| b == b'>')
        {
            let inner_start = i + 2 + gt + 1;
            if let Some(rel) = find_sub(&data[inner_start..], &close) {
                let inner_end = inner_start + rel;
                out.extend_from_slice(&data[inner_start..inner_end]);
                i = inner_end + close.len();
                continue 'outer;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn pal_new1_text_fun(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(text_addr) = (unsafe { context.read_stack_slot(2) }) else {
        return;
    };
    if text_addr == 0 {
        return;
    }
    let line = crate::engine::safe_read::c_string(text_addr, 4096);
    let len = line.len();
    if len == 0 {
        return;
    }
    let (start, end) = trim_pal_line(&line);
    if end <= start {
        return;
    }
    buffer.assign_bytes(&line[start..end]);
}

fn trim_pal_line(line: &[u8]) -> (usize, usize) {
    let mut start = 0usize;
    let mut end = line.len();
    if line.len() >= 2 && line[0] == b'<' && line[1] == b'c' {
        if let Some(rel) = line[2..].iter().position(|&b| b == b'>') {
            start = 2 + rel + 1;
        } else {
            return (start, end);
        }
    }

    if end >= start + 4
        && line[end - 1] == b'>'
        && line[end - 2] == b'c'
        && line[end - 3] == b'/'
        && line[end - 4] == b'<'
    {
        end -= 4;
    }
    (start, end)
}

pub(crate) fn pal_new1_rebuild(translated: &[u8], suffix: &[u8], capacity: usize) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut new_data = Vec::with_capacity(translated.len() + suffix.len() + 1);
    new_data.extend_from_slice(translated);
    new_data.extend_from_slice(suffix);
    new_data.truncate(capacity);
    new_data.push(0);
    new_data
}

pub(crate) fn pal_new1_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let text_addr = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    if text_addr == 0 {
        return None;
    }
    let line = crate::engine::safe_read::c_string(text_addr, 4096);
    if line.is_empty() {
        return None;
    }
    let (start, end) = trim_pal_line(&line);
    if end <= start {
        return None;
    }
    let trimmed_addr = text_addr.checked_add(start)?;
    let suffix = &line[end..];
    let capacity = line.len() - start;
    let bytes = pal_new1_rebuild(translated, suffix, capacity);
    Some(EmbedWrite::in_place(trimmed_addr, bytes))
}

impl HookConfig {
    pub fn pal_new1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Pal",
            hook_type: HookType::USING_STRING | HookType::EMBED_ABLE | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(pal_ruby_remove),
            text_fun: Some(pal_new1_text_fun),
            line_separator: &[],
        }
    }

    pub fn pal_redcheris() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Pal",
            hook_type: HookType::USING_STRING | HookType::EMBED_ABLE | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(pal_ruby_remove),
            text_fun: None,
            line_separator: &[b'<' as u16, b'b' as u16, b'r' as u16, b'>' as u16],
        }
    }

    pub fn pal_old() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Pal",
            hook_type: HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn pal_new2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Pal",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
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
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PalAdapter;

impl PalAdapter {
    pub const fn name(self) -> &'static str {
        "Pal"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("dll\\Pal.dll").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn discover_old(input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(OLD_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let window = range.bytes.len().min(X64_MAX_REL_ADDR);
            if let Some(offset) = pat.find(&range.bytes[..window]) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(resolved) = super::config::resolve_scan_match(
                    AddressResolution::MatchPlusConstant {
                        constant: OLD_OFFSET,
                    },
                    range,
                    match_address,
                ) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: resolved,
                    config: HookConfig::pal_old(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_new2(input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(NEW2_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::pal_new2(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_redcheris(input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(REDCHERIS_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(fn_addr) = super::scan::find_enclosing_aligned_function(
                    range,
                    addr,
                    super::scan::MAX_FUNCTION_SIZE,
                ) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: fn_addr,
                    config: HookConfig::pal_redcheris(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_new1(input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(NEW1_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::pal_new1(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_b1(input: &dyn ScanInput) -> DiscoveryResult {
        super::config::first_success(vec![
            Box::new(move || Self::discover_old(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || Self::discover_new2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        super::config::run_all_strategies(vec![
            Box::new(move || Self::discover_b1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || Self::discover_new1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || Self::discover_redcheris(input))
                as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

super::impl_engine_adapter!(PalAdapter);

#[cfg(test)]
#[path = "../../tests/unit/engine/pal.rs"]
mod tests;
