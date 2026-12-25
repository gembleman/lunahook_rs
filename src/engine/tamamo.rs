use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{
    FilterBuffer, all_ascii_bytes, string_filter_between_bytes, string_filter_bytes,
};
use crate::params::{HookParam, HookType};

const SIG_NEW: &str = "8B D6 85 FF 74 0E 57 8D 04 0B 50 52 E8";

const NEW_ADDR_OFFSET: usize = 12;
const SIG_OLD: &str = "72 11 56 FF 75 10 FF 75 08 E8";

const OLD_ADDR_OFFSET: usize = 8;

const VNR_TEXT_CAPACITY: usize = 1500;

pub fn special_hook_tamamo(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let text_addr = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    let size = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    if text_addr == 0 || !(0..VNR_TEXT_CAPACITY).contains(&size) || size == 0 {
        return;
    }
    let Some(raw) = crate::engine::safe_read::bytes(text_addr, size + 1) else {
        return;
    };
    if raw[size] != 0 || raw[..size].contains(&0) {
        return;
    }
    let bytes = raw[..size].to_vec();
    if all_ascii_bytes(&bytes) {
        return;
    }

    *split = unsafe { context.read_stack_slot(5) };

    buffer.assign_bytes(&bytes);
}

pub fn tamamo_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes().contains(&b'<') {
        string_filter_bytes(buffer, b"<e>");
    }
    string_filter_bytes(buffer, b"\x0d\x0a\x81\x40");
    string_filter_between_bytes(buffer, b"<", b">");
    string_filter_between_bytes(buffer, b"{", b"}");
}

pub const TAMAMO_FACE_MARKER: &[u8] = b"face_%s_%s.png";

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn quote_sub(data: &[u8], open: [u8; 2], close: [u8; 2], keep_inner: bool) -> Option<Vec<u8>> {
    let mut last_open = None;
    let mut i = 0usize;
    while i + 2 <= data.len() {
        if data[i] == open[0] && data[i + 1] == open[1] {
            last_open = Some(i);
        }
        i += 1;
    }
    let open_at = last_open?;

    let close_rel = data[open_at + 2..].windows(2).position(|w| w == close)?;
    let close_at = open_at + 2 + close_rel;
    if keep_inner {
        Some(data[open_at..=close_at + 1].to_vec())
    } else {
        Some(data[..open_at].to_vec())
    }
}

pub fn tamamo_gettext_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let mut data = buffer.as_bytes().to_vec();
    data = remove_spans(&data, b"{#", b"}");
    data = remove_spans(&data, b"<", b">");
    for (open, close) in [
        ([0x81u8, 0x75], [0x81u8, 0x76]),
        ([0x81u8, 0x69], [0x81u8, 0x6a]),
    ] {
        if let Some(next) = quote_sub(&data, open, close, true) {
            data = next;
        }
    }
    buffer.assign_vec(data);
}

pub fn tamamo_getname_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let data = buffer.as_bytes().to_vec();
    for (open, close) in [
        ([0x81u8, 0x75], [0x81u8, 0x76]),
        ([0x81u8, 0x69], [0x81u8, 0x6a]),
    ] {
        let has_open = find_sub(&data, &open).is_some();
        let has_close = find_sub(&data, &close).is_some();
        if has_open && has_close {
            if let Some(next) = quote_sub(&data, open, close, false) {
                buffer.assign_vec(next);
            }
            return;
        }
    }
    buffer.clear();
}

fn remove_spans(data: &[u8], open: &[u8], close: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    'outer: while i < data.len() {
        if data[i..].starts_with(open)
            && let Some(rel) = data[i + open.len()..]
                .windows(close.len())
                .position(|w| w == close)
        {
            i += open.len() + rel + close.len();
            continue 'outer;
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

impl HookConfig {
    pub fn tamamo() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Tamamo",
            hook_type: HookType::USING_STRING
                .union(HookType::USING_SPLIT)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(tamamo_filter),
            text_fun: Some(special_hook_tamamo),
            line_separator: &[],
        }
    }

    pub fn tamamo3_text() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "tamamo_text",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(tamamo_gettext_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn tamamo3_name() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "tamamo_name",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(tamamo_getname_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TamamoAdapter;

impl TamamoAdapter {
    pub const fn name(self) -> &'static str {
        "Tamamo"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        for pattern in ["data.pck", "image.pck", "script.pck"] {
            if !FileEvidence::parse(pattern).matches_any(input) {
                return DetectionResult::NoMatch;
            }
        }
        DetectionResult::Match
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        use super::config::first_success;
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let aa = self.tamamo3(input);
        first_success(vec![
            Box::new(move || strategy_new(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || strategy_old(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || aa) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }

    fn tamamo3(self, input: &dyn ScanInput) -> DiscoveryResult {
        let mut marker_addrs = Vec::new();
        for range in input.ranges().iter() {
            if let Some(offset) = find_sub(&range.bytes, TAMAMO_FACE_MARKER)
                && let Some(addr) = range.base.checked_add(offset)
            {
                marker_addrs.push(addr);
            }
        }
        if marker_addrs.is_empty() {
            return DiscoveryResult::NoMatch;
        }

        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for marker in &marker_addrs {
                let probe = push_imm32_pattern(*marker);
                for offset in probe.scan(&range.bytes) {
                    let Some(site) = range.base.checked_add(offset) else {
                        continue;
                    };
                    let Some(fn_addr) = super::scan::find_enclosing_aligned_function(
                        range,
                        site,
                        super::scan::MAX_FUNCTION_SIZE,
                    ) else {
                        continue;
                    };
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::tamamo3_text(),
                    });

                    if let Some(name_addr) = fn_addr.checked_add(5) {
                        candidates.push(HookCandidate {
                            address: name_addr,
                            config: HookConfig::tamamo3_name(),
                        });
                    }
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn push_imm32_pattern(value: usize) -> BytePattern {
    let mut bytes = Vec::with_capacity(5);
    bytes.push(0x68);
    bytes.extend_from_slice(&(value as u32).to_le_bytes());
    BytePattern::from_bytes_mask(&bytes, &[u8::MAX; 5]).expect("push imm32 pattern is explicit")
}

fn strategy_new(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let pat = BytePattern::must_parse(SIG_NEW);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: addr.wrapping_add(NEW_ADDR_OFFSET),
                config: HookConfig::tamamo(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

fn strategy_old(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let pat = BytePattern::must_parse(SIG_OLD);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: addr.wrapping_add(OLD_ADDR_OFFSET),
                config: HookConfig::tamamo(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

super::impl_engine_adapter!(TamamoAdapter);

#[cfg(test)]
#[path = "../../tests/unit/engine/tamamo.rs"]
mod tests;
