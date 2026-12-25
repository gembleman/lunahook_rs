use std::collections::VecDeque;
use std::sync::Mutex;

use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_call_address, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, char_filter_bytes};
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::{HookParam, HookType};
use crate::stringutils::{end_with_bytes, re_sub_bytes};
use crate::text::TextReadOptions;

pub const DBCS_MODULE: &str = "kernel32.dll";
pub const DBCS_SYMBOL: &str = "IsDBCSLeadByte";

pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

const SIG: &str = "8A 08 80 F9 09 75 ??";

const CALLER_START_OFFSET: usize = 0x1000;

const DISPATCH_HEAD: [u8; 3] = [0x51, 0xFF, 0x15];

const EGOTO_SIG: &str = "a1 ?? ?? ?? ?? 53 8b 5c 24 0c 55 8b a8 ?? ?? ?? ?? \
    8b 90 ?? ?? ?? ?? 56 8b b0 ?? ?? ?? ?? 2b ee 57 8d 4c 2b 02 3b ca \
    0f 82 ?? ?? ?? ?? 8b 88 ?? ?? ?? ?? 6a 00 83 c9 08";

pub fn eme_tab_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_filter_bytes(buffer, b'\t');
}

impl HookConfig {
    pub fn emonengine() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmonEngine",
            hook_type: HookType::NO_CONTEXT | HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(eme_tab_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn egoto() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "egoto",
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
            filter: Some(egoto_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn takeout() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "takeout",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(takeout_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

static EGOTO_LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn egoto_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes().to_vec();
    let mut duplicate = false;
    if let Ok(mut last) = EGOTO_LAST.lock() {
        duplicate = end_with_bytes(&last, &s);
        *last = s.clone();
    }
    if duplicate {
        buffer.clear();
        return;
    }
    let mut out = re_sub_bytes(&s, r"\t(\x81\x40)*", "");
    out = re_sub_bytes(&out, r"^\x81\x40", "");
    out.retain(|&b| b != b'\r');
    buffer.assign_bytes(&out);
}

static TAKEOUT_LRU: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());

const TAKEOUT_LRU_CAPACITY: usize = 10;

fn takeout_lru_touch(text: &[u8]) -> bool {
    let Ok(mut cache) = TAKEOUT_LRU.lock() else {
        return false;
    };
    if let Some(pos) = cache.iter().position(|entry| entry.as_slice() == text) {
        let entry = cache.remove(pos).expect("just located entry");
        cache.push_front(entry);
        return true;
    }
    cache.push_front(text.to_vec());
    while cache.len() > TAKEOUT_LRU_CAPACITY {
        cache.pop_back();
    }
    false
}

fn takeout_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_filter_bytes(buffer, b'\t');
    if takeout_lru_touch(buffer.as_bytes()) {
        buffer.clear();
    }
}

fn live_enclosing_aligned_function(return_address: usize) -> Option<usize> {
    let start = return_address.saturating_sub(MAX_FUNCTION_SIZE) & !0xf;
    let length = return_address.checked_sub(start)?.checked_add(0x10)?;
    let bytes = crate::engine::safe_read::bytes(start, length)?;
    let range = ScanRange::new(start, bytes, true)?;
    find_enclosing_aligned_function(&range, return_address, MAX_FUNCTION_SIZE)
}

fn takeout_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    let stack = context.hook().stack as usize;
    let Some(return_address) = crate::engine::safe_read::usize(stack) else {
        return TriggerOutcome::Miss;
    };
    let Some(address) = live_enclosing_aligned_function(return_address) else {
        return TriggerOutcome::Miss;
    };
    context.install(HookCandidate {
        address,
        config: HookConfig::takeout(),
    });
    TriggerOutcome::Matched
}

pub fn takeout_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        GLYPH_MODULE,
        GLYPH_SYMBOL,
        TriggerRearmPolicy::OnInstallFailure,
        takeout_trigger,
    )
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EmeAdapter;

impl EmeAdapter {
    pub const fn name(self) -> &'static str {
        "EmonEngine"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if super::check::FileEvidence::parse("emecfg.ecf").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn slot_holds_export(input: &dyn ScanInput, slot: usize, is_dbcs: usize) -> Option<bool> {
        for range in input.ranges() {
            let idx = slot.checked_sub(range.base)?;
            if idx + 4 > range.bytes.len() {
                continue;
            }
            let value = u32::from_le_bytes(
                range.bytes[idx..idx + 4]
                    .try_into()
                    .expect("4-byte slot read"),
            ) as usize;
            return Some(value == is_dbcs);
        }
        None
    }

    fn emeengine(input: &dyn ScanInput, is_dbcs: usize) -> DiscoveryResult {
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let idx = offset;

                let off = range.bytes[idx + SIG_BYTES - 1] as usize;
                let target_idx = idx + SIG_BYTES + off;
                if target_idx + 7 > range.bytes.len() {
                    continue;
                }
                if range.bytes[target_idx..target_idx + 3] != DISPATCH_HEAD {
                    continue;
                }

                let slot = u32::from_le_bytes(
                    range.bytes[target_idx + 3..target_idx + 7]
                        .try_into()
                        .expect("4-byte slot operand"),
                ) as usize;
                match Self::slot_holds_export(input, slot, is_dbcs) {
                    Some(false) => continue,
                    Some(true) | None => {
                        let addr = range.base + idx;
                        return DiscoveryResult::Found(vec![HookCandidate {
                            address: addr,
                            config: HookConfig::emonengine(),
                        }]);
                    }
                }
            }
        }

        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(addr) = find_call_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                is_dbcs,
                CALLER_START_OFFSET,
                0,
            ) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::emonengine(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        is_dbcs: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(is_dbcs) = is_dbcs else {
            return DiscoveryResult::NoMatch;
        };
        Self::emeengine(input, is_dbcs)
    }

    pub fn egoto(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(EGOTO_SIG);
        let mut found = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                found.push(HookCandidate {
                    address: range.base + offset,
                    config: HookConfig::egoto(),
                });
            }
        }
        DiscoveryResult::from_candidates(found)
    }
}

pub fn egoto_present(discovered: &DiscoveryResult) -> bool {
    discovered
        .candidates()
        .iter()
        .any(|candidate| candidate.config.name == "egoto")
}

const SIG_BYTES: usize = 7;
#[cfg(test)]
#[path = "../../tests/unit/engine/eme.rs"]
mod tests;
