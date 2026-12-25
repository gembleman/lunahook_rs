use super::check::{FileEvidence, check_file_all};
use super::config::run_all_strategies;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const GATE_FILE: &str = "live.dll";

const HOOK_SIG: &str = "64 89 20 8B 45 0C 50";

const LIVE2_SIG: &str = "33 C0 8A 45 ?? 3D AA 00 00 00 0F 87 ?? ?? ?? ?? FF 24 85 ?? ?? ?? ??";

const JUMP_INDEX: usize = 0x32;

const CHECKOK: &str = "8D 55 ?? 8B C3 8B 08 FF 91 ?? ?? ?? ?? 8B 55 ??";

pub fn live_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use crate::stringutils::start_with_bytes;

    static LAST: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

    let s = buffer.as_bytes().to_vec();
    let mut last = LAST.lock().expect("Live filter lock poisoned");

    let rest = if start_with_bytes(&s, &last) {
        s.get(last.len()..).unwrap_or_default()
    } else {
        &s[..]
    };
    buffer.assign_bytes(trim_whitespace(rest));
    *last = s;
}

pub fn trim_whitespace(bytes: &[u8]) -> &[u8] {
    let is_space = |b: u8| matches!(b, 0x09 | 0x0A | 0x0B | 0x0C | 0x0D | 0x20);
    let start = bytes
        .iter()
        .position(|&b| !is_space(b))
        .unwrap_or(bytes.len());
    match bytes.iter().rposition(|&b| !is_space(b)) {
        Some(last) => &bytes[start..=last],
        None => &bytes[start..start],
    }
}

impl HookConfig {
    fn live_hook() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Live",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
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

    fn live2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Live2",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(live_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LiveAdapter;

impl LiveAdapter {
    pub const fn name(self) -> &'static str {
        "Live"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(input, &[FileEvidence::parse(GATE_FILE)]) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn insert_live_hook(input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(HOOK_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::live_hook(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn live2(input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(LIVE2_SIG);
        let checkok = BytePattern::must_parse(CHECKOK);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = pat.find(&range.bytes) else {
                continue;
            };
            let bytes = &range.bytes;

            let sig_len = pat.len();
            let jmptable = u32::from_le_bytes(
                bytes[offset + sig_len - 4..offset + sig_len]
                    .try_into()
                    .expect("4-byte jumptable disp"),
            ) as usize;

            if jmptable < range.base {
                continue;
            }
            let table_off = (jmptable - range.base)
                .checked_add(JUMP_INDEX * 4)
                .and_then(|end| end.checked_add(4));
            let Some(table_off) = table_off else {
                continue;
            };
            if table_off > bytes.len() {
                continue;
            }

            let target = u32::from_le_bytes(
                bytes[jmptable - range.base + JUMP_INDEX * 4..table_off]
                    .try_into()
                    .expect("4-byte jumptable entry"),
            ) as usize;
            if target < range.base {
                continue;
            }
            let target_off = target - range.base;
            let end = target_off.checked_add(checkok.len());
            let Some(end) = end else {
                continue;
            };
            if end > bytes.len() || !checkok.matches(&bytes[target_off..end]) {
                continue;
            }
            let Some(hook) = target.checked_add(checkok.len()) else {
                continue;
            };
            if hook >= range.base + bytes.len() {
                continue;
            }
            return DiscoveryResult::Found(vec![HookCandidate {
                address: hook,
                config: HookConfig::live2(),
            }]);
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        run_all_strategies(vec![
            Box::new(|| Self::insert_live_hook(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| Self::live2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

super::impl_engine_adapter!(LiveAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/live.rs"]
mod tests;
