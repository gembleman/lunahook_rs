use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

const SIG: &str = "68 E8 03 00 00 6A 00";

const SIG_LEN: usize = 7;

const MAX_CALL_SCAN: usize = 5;

const PROC_83EC1C: &str = "83 EC 1C";

const PROC_WINDOW: usize = 0x20;

pub fn gazelle_text_fun(
    context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static LAST: Mutex<Option<HashMap<usize, Vec<u8>>>> = Mutex::new(None);

    let slot = (hp.offset / 4) as usize;
    let data_addr = unsafe { context.read_stack_slot(slot) }.unwrap_or(0);
    if data_addr == 0 {
        return;
    }

    let bytes = read_cstr(data_addr, 4096);

    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);

    let mut map = LAST.lock().expect("gazelle filter mutex");
    let map = map.get_or_insert_with(HashMap::new);

    if map.get(&retaddr).is_some_and(|prev| *prev == bytes) {
        return;
    }
    map.insert(retaddr, bytes.clone());

    buffer.assign_bytes(&bytes);
}

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

fn config_for(slot: usize) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "NNNhook",
        hook_type: HookType::USING_STRING,
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot))),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: Some(gazelle_text_fun),
        line_separator: &[],
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GazelleAdapter;

impl GazelleAdapter {
    pub const fn name(self) -> &'static str {
        "gazelle"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("nnndir/*.txt").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(mut addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(funcaddr) = resolve_call_target(range, &mut addr, offset) else {
                    continue;
                };

                let probe = BytePattern::must_parse(PROC_83EC1C);
                let window = range
                    .bytes
                    .get(funcaddr - range.base..funcaddr - range.base + PROC_WINDOW)
                    .unwrap_or(&[]);
                let slot = if probe.find(window).is_some() { 6 } else { 5 };
                candidates.push(HookCandidate {
                    address: funcaddr,
                    config: config_for(slot),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn resolve_call_target(range: &ScanRange, addr: &mut usize, offset: usize) -> Option<usize> {
    let mut idx = offset + SIG_LEN;
    let mut found = None;
    for _ in 0..MAX_CALL_SCAN {
        let byte = *range.bytes.get(idx)?;
        idx += 1;
        if byte == 0xE8 {
            found = Some(idx);
            break;
        }
    }
    let idx = found?;
    let rel = u32::from_le_bytes(range.bytes.get(idx..idx + 4)?.try_into().ok()?);
    *addr = range.base.checked_add(idx)?;

    Some((*addr as u32).wrapping_add(rel) as usize)
}

super::impl_engine_adapter!(GazelleAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/gazelle.rs"]
mod tests;
