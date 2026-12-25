use std::collections::VecDeque;
use std::sync::Mutex;

use super::check::{CheckBy, FileEvidence, check};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub fn xxkata_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    all_ascii_filter_bytes(buffer);
}

pub const WSPRINTF_MODULE: &str = "user32.dll";
pub const WSPRINTF_SYMBOL: &str = "wsprintfA";

pub const PRINCESS_SOFT_FILES: &[&str] = &[
    "pac/voice.hed",
    "pac/voice.pac",
    "pac/se.hed",
    "pac/se.pac",
    "pac/snd.hed",
    "pac/snd.pac",
    "pac/vis.hed",
    "pac/vis.pac",
    "pac/tak.hed",
    "pac/tak.pac",
];

pub fn is_princess_soft(input: &dyn DetectionInput) -> bool {
    check(&CheckBy::FileAll(PRINCESS_SOFT_FILES), input)
}

const SIG: &str = "CC CC 55 8B EC 83 EC 08 89 4D F8 8B 4D F8 83 C1 1C E8";

const ADDR_OFFSET: usize = 2;

const SCENARIO_BYTES1: &str = "89 88 AC 02 00 00 8B 55 FC D9 EE";

const SCENARIO_BYTES2: &str = "83 E0 0C 83 F8 04 75 07 D9 EE";

const SCENARIO_TEXT_MAX: usize = 4096;

const SCENARIO_CALLER_CODE: u32 = 0x5010_458b;

const SCENARIO_ROLE_SCENARIO: usize = 1;
const SCENARIO_ROLE_OTHER: usize = 3;

static SCENARIO_CACHE: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());

const SCENARIO_CACHE_CAPACITY: usize = 100;

fn scenario_cache_put(entry: Vec<u8>) {
    let Ok(mut cache) = SCENARIO_CACHE.lock() else {
        return;
    };
    cache.retain(|existing| existing != &entry);
    cache.push_front(entry);
    while cache.len() > SCENARIO_CACHE_CAPACITY {
        cache.pop_back();
    }
}

fn scenario_cache_contains(entry: &[u8]) -> bool {
    SCENARIO_CACHE
        .lock()
        .map(|cache| cache.iter().any(|existing| existing == entry))
        .unwrap_or(false)
}

pub fn lunasoft_embed_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let Some(text_addr) = (unsafe { context.read_stack_slot(1) }) else {
        return;
    };
    if text_addr == 0 {
        return;
    }
    let text = crate::engine::safe_read::c_string(text_addr, SCENARIO_TEXT_MAX);
    if text.is_empty() {
        return;
    }
    if scenario_cache_contains(&text) {
        return;
    }

    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    let role = if crate::engine::safe_read::u32(retaddr) == Some(SCENARIO_CALLER_CODE) {
        SCENARIO_ROLE_SCENARIO
    } else {
        SCENARIO_ROLE_OTHER
    };
    *split = Some(role);

    buffer.assign_bytes(&text);
}

pub(crate) fn lunasoft_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let slot_address = context.stack_slot_address(1)?;

    let new_data = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end])
        .to_vec();

    scenario_cache_put(new_data.clone());

    let mut buffer = new_data;
    buffer.push(0);
    Some(EmbedWrite::memory(slot_address, buffer))
}

impl HookConfig {
    pub fn lunasoft() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "LunaSoft",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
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

    pub fn xxkata() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "XXkata",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(xxkata_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn embed_lunasoft() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EMBEDLUNA",
            hook_type: HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT
                | HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(lunasoft_embed_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LunaSoftAdapter;

impl LunaSoftAdapter {
    pub const fn name(self) -> &'static str {
        "LunaSoft"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Pac\\*.pac").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn lunasoft_hook(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset + ADDR_OFFSET) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: addr,
                    config: HookConfig::lunasoft(),
                });
            }
        }
        candidates
    }

    fn xxkata(wsprintf_addr: Option<usize>) -> Vec<HookCandidate> {
        let Some(addr) = wsprintf_addr else {
            return Vec::new();
        };
        vec![HookCandidate {
            address: addr,
            config: HookConfig::xxkata(),
        }]
    }

    fn find_scenario_function(input: &dyn ScanInput, pattern: &BytePattern) -> Option<usize> {
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pattern.find(&range.bytes) {
                let match_addr = range.base.checked_add(offset)?;
                return find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE);
            }
        }
        None
    }

    fn scenario_hook(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let bytes1 = BytePattern::must_parse(SCENARIO_BYTES1);
        let Some(addr1) = Self::find_scenario_function(input, &bytes1) else {
            return Vec::new();
        };
        let bytes2 = BytePattern::must_parse(SCENARIO_BYTES2);
        let Some(addr2) = Self::find_scenario_function(input, &bytes2) else {
            return Vec::new();
        };
        vec![
            HookCandidate {
                address: addr1,
                config: HookConfig::embed_lunasoft(),
            },
            HookCandidate {
                address: addr2,
                config: HookConfig::embed_lunasoft(),
            },
        ]
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        wsprintf_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Self::lunasoft_hook(input);
        if candidates.is_empty() {
            candidates = Self::xxkata(wsprintf_addr);
        }
        candidates.extend(Self::scenario_hook(input));
        DiscoveryResult::from_candidates(candidates)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/lunasoft.rs"]
mod tests;
