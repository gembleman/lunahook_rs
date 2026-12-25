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
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG: &str = "68 E8 03 00 00 6A 00";

const PROBE: &str = "83 EC 1C";

impl HookConfig {
    fn nnnconfig(slot: usize) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NNNhook",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(nnn_text_fun),
            line_separator: &[],
        }
    }
}

pub fn nnn_text_fun(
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

    let mut map = LAST.lock().expect("NNN text fun mutex");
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

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NnnConfigAdapter;

impl NnnConfigAdapter {
    pub const fn name(self) -> &'static str {
        "NNNConfig"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("nnnConfig2.exe").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        let probe = BytePattern::parse(PROBE).expect("NNN probe is valid");
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(match_idx) = pat.find(&range.bytes) {
                let mut e8_idx = None;
                for k in 0..5 {
                    let idx = match_idx + 7 + k;
                    if range.bytes.get(idx) == Some(&0xe8) {
                        e8_idx = Some(idx);
                        break;
                    }
                }
                let Some(e8_idx) = e8_idx else {
                    continue;
                };
                let Some(end) = e8_idx.checked_add(5) else {
                    continue;
                };
                let Some(rel_bytes) = range.bytes.get(e8_idx + 1..end) else {
                    continue;
                };
                let rel = i32::from_le_bytes(rel_bytes.try_into().expect("4-byte rel32"));

                let Some(base) = range.base.checked_add(end) else {
                    continue;
                };
                let Some(funcaddr) = (base as i64).checked_add(rel as i64) else {
                    continue;
                };
                let Ok(funcaddr) = usize::try_from(funcaddr) else {
                    continue;
                };
                if funcaddr < range.base || funcaddr > range.base + range.bytes.len() {
                    continue;
                }

                let start_idx = funcaddr - range.base;
                let probe_bytes =
                    &range.bytes[start_idx..(start_idx + 0x20).min(range.bytes.len())];
                let slot = if probe.find(probe_bytes).is_some() {
                    5
                } else {
                    6
                };
                let Some(address) = range.base.checked_add(start_idx) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::nnnconfig(slot),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/nnnconfig.rs"]
mod tests;
