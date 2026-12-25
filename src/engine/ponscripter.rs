use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{find_xref_reverse_check_call_op, reverse_find_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG_PONS_ENG: &str = "89 d0 8d 75 d8 89 55 b4 83 c0 01 89 45 c0";

const SIG_PONS_JAP: &str =
    "8d 87 ?? ?? ?? ?? 8b 0d ?? ?? ?? ?? 89 55 b4 c6 45 ae 00 89 45 a4 8b 01 8b 75 b4";

const PONS_SENTINEL: &str =
    "43 42 53 74 72 69 6e 67 3a 3a 46 61 69 6c 75 72 65 20 69 6e 20 28 43 42 53 74 72 69 6e 67";

const SIG_PONS: &str = "55 57 56 53 83 ec ?? 8b 5c 24 ?? 8b 7c 24 ?? 8b 74 24 ?? 85 db 0f 84 ?? ?? ?? ?? 8b 43 08 85 c0 89 44 24 0c 0f 84 ?? ?? ?? ?? 8b 43 04 85 c0 78 ?? 8b 13 39 d0 7f ?? 85 d2 7e ?? 85 ff 8d 76 00 74 ?? 89 f5 c1 ed 1f";

fn pons_eng_addr_offset() -> usize {
    SIG_PONS_ENG.split_whitespace().count() - 3
}

impl HookConfig {
    fn pons_eng() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "PONScripterEng",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(ponscripter_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn pons_jap() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "PONScripterJap",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(ponscripter_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn pons_hook() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "PONScripter",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8 | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0xc },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(ponscripter_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn pons() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "PONScripter2",
            hook_type: HookType::USING_CHAR | HookType::CODEC_UTF8 | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions {
                    mode: crate::text::TextReadMode::SingleChar,
                    invalid: crate::text::InvalidEncodingPolicy::Reject,
                },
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
}

pub fn ponscripter_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let end = buffer
        .ascii_view()
        .iter()
        .position(|b| matches!(b, b'^' | b'@' | b'\\' | b'\n'));
    if let Some(end) = end {
        buffer.retain_range(0..end);
    }

    use std::sync::Mutex;
    static PREV: Mutex<Option<Vec<u8>>> = Mutex::new(None);
    let text = buffer.as_bytes().to_vec();
    if let Ok(mut prev) = PREV.lock() {
        if prev.as_deref() == Some(text.as_slice()) {
            buffer.clear();
            return;
        }
        *prev = Some(text);
    }

    let without = strip_hash_group(buffer.as_bytes());
    buffer.assign_bytes(&without);
}

fn strip_hash_group(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            i += 7;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

pub fn insert_pons_eng(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_PONS_ENG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes)
            && let Some(address) = range.base.checked_add(offset + pons_eng_addr_offset())
        {
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::pons_eng(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

pub fn insert_pons_jap(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_PONS_JAP);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::pons_jap(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

pub fn insert_pons_hook(input: &dyn ScanInput) -> DiscoveryResult {
    let sentinel = BytePattern::must_parse(PONS_SENTINEL);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(off) = sentinel.find(&range.bytes) else {
            continue;
        };
        let str_addr = range.base + off;

        let needle = (str_addr as u32).to_le_bytes();
        let pat = BytePattern::from_bytes_mask(&needle, &[u8::MAX; 4]).expect("4 bytes");
        let Some(Some(called_at)) = pat.find(&range.bytes).map(|o| range.base.checked_add(o))
        else {
            continue;
        };

        let prologue = BytePattern::parse("55 8b ec").expect("prologue A");
        let prologue2 = BytePattern::parse("55 89 e5").expect("prologue B");
        let got = reverse_find_in_range(&prologue, range, called_at, 0x100)
            .or_else(|| reverse_find_in_range(&prologue2, range, called_at, 0x100));
        if let Some(address) = got {
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::pons_hook(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

pub fn insert_pons(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_PONS);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base + offset;
        let xrefs = find_xref_reverse_check_call_op(range, match_addr, 0xe8);
        if xrefs.len() != 1 {
            continue;
        }

        let mut addr = xrefs[0];
        let mut address = None;
        while xrefs[0].saturating_sub(addr) < 0x30 {
            let idx = addr.checked_sub(range.base);
            match idx.and_then(|i| range.bytes.get(i)) {
                Some(0x55) => {
                    address = Some(addr);
                    break;
                }
                Some(_) => {
                    let Some(next) = addr.checked_sub(1) else {
                        break;
                    };
                    addr = next;
                }
                None => break,
            }
        }
        let Some(address) = address else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::pons(),
        }]);
    }
    DiscoveryResult::NoMatch
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PonscripterAdapter;

impl PonscripterAdapter {
    pub const fn name(self) -> &'static str {
        "PONScripter"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check(&CheckBy::File("arc.nsa"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let eng = insert_pons_eng(input);
        if let DiscoveryResult::Found(_) = eng {
            return eng;
        }
        let jap = insert_pons_jap(input);
        if let DiscoveryResult::Found(_) = jap {
            return jap;
        }
        super::config::first_success(vec![
            Box::new(|| insert_pons(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| insert_pons_hook(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

super::impl_engine_adapter!(PonscripterAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/ponscripter.rs"]
mod tests;
