use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot, first_success,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_funcstart, reverse_find_in_range,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::{
    end_with_bytes, start_with_bytes, str_replace_bytes, str_replace_shiftjis, str_split_bytes,
};
use std::collections::HashMap;
use std::sync::Mutex;

const FILE_EVIDENCE: &str = "*.dpk";

const SIG_1: &str = "80 3F 60 75 ?? 80 7F 01 23 75 ?? 6A 60 6A 60 57 E8 ?? ?? ?? ??";

const SIG_2: &str = "66 81 ?? 84 AA 74 07 66 81 ?? 84 9F 75 0B";

const INT3_PROLOGUE: &str = "CC 83 EC ??";

const PROLOGUE_BACK: usize = 0x100;

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

pub fn dac_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    type Map = HashMap<usize, Vec<u8>>;
    static MAP: Mutex<Option<Map>> = Mutex::new(None);

    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    let mut map = MAP.lock().expect("dac mutex");
    let map = map.get_or_insert_with(HashMap::new);
    let data_addr = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    let raw = read_cstr(data_addr, 16 * 1024);

    let first = str_split_bytes(&raw, b"\n")
        .into_iter()
        .next()
        .unwrap_or_default();
    let thisthread = map.entry(retaddr).or_default();

    if end_with_bytes(thisthread, &first) {
        return;
    }
    *thisthread = first.clone();
    let mut s = str_replace_shiftjis(&first, b"`#`{$$lines}", b"");
    s = str_replace_bytes(&s, b"\n", b"");
    s = str_replace_bytes(&s, b"\r", b"");
    buffer.assign_bytes(&s);
}

pub fn dac2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    type Map = HashMap<usize, Vec<u8>>;
    static MAP: Mutex<Option<Map>> = Mutex::new(None);

    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    let mut map = MAP.lock().expect("dac2 mutex");
    let map = map.get_or_insert_with(HashMap::new);
    let data_addr = unsafe { context.read_stack_slot(6) }.unwrap_or(0);
    let s = read_cstr(data_addr, 16 * 1024);
    let thisthread = map.entry(retaddr).or_default();

    let emitted = if start_with_bytes(&s, thisthread) {
        s[thisthread.len()..].to_vec()
    } else {
        s.clone()
    };

    *thisthread = s;
    buffer.assign_bytes(&emitted);
}

impl HookConfig {
    fn dac() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "DAC",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(dac_text_fun),
            line_separator: &[],
        }
    }

    fn dac2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "DAC2",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(dac2_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DacAdapter;

impl DacAdapter {
    pub const fn name(self) -> &'static str {
        "DAC"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(input, &[FileEvidence::parse(FILE_EVIDENCE)]) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        first_success(vec![
            Box::new(|| attach1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| attach2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn attach1(input: &dyn ScanInput) -> DiscoveryResult {
    let sig = BytePattern::must_parse(SIG_1);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = sig.find(&range.bytes) else {
            continue;
        };
        let Some(addr) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(func) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE) else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address: func,
            config: HookConfig::dac(),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn attach2(input: &dyn ScanInput) -> DiscoveryResult {
    let sig = BytePattern::must_parse(SIG_2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = sig.find(&range.bytes) else {
            continue;
        };
        let Some(addr) = range.base.checked_add(offset) else {
            continue;
        };

        let func = find_funcstart(range, addr, PROLOGUE_BACK).or_else(|| {
            let prologue = BytePattern::must_parse(INT3_PROLOGUE);
            reverse_find_in_range(&prologue, range, addr, PROLOGUE_BACK).map(|a| a + 1)
        });
        let Some(func) = func else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address: func,
            config: HookConfig::dac2(),
        }]);
    }
    DiscoveryResult::NoMatch
}

super::impl_engine_adapter!(DacAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/dac.rs"]
mod tests;
