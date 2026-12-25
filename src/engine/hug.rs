use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_push_imm32_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::{start_with_bytes, str_replace_shiftjis};
use std::collections::HashMap;

const FILE_EVIDENCE: [&str; 7] = [
    "data/data*.hud",
    "data/img.hud",
    "data/mv.hud",
    "data/se.hud",
    "data/txt.hud",
    "data/vo.hud",
    "data/bgm/*.hum",
];

const SIG: &str =
    "83 74 83 48 83 93 83 67 83 6E 83 93 83 68 83 8B 92 6C 82 AA 88 D9 8F ED 82 C5 82 B7 0A";

const RET_STRIP: &[u8] = b"\x81\x40";

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

pub fn hug_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    use std::sync::Mutex;
    type LastLines = HashMap<(i32, i32), Vec<u8>>;
    static LASTS: Mutex<Option<LastLines>> = Mutex::new(None);

    let x = unsafe { context.read_stack_slot(1) }.unwrap_or(0) as i32;
    let y = unsafe { context.read_stack_slot(2) }.unwrap_or(0) as i32;

    if x != 0x37 && x != 0x3c {
        return;
    }

    let data_addr = unsafe { context.read_stack_slot(3) }.unwrap_or(0);
    let text = read_cstr(data_addr, 16 * 1024);

    *split = Some(x as usize);

    let mut lasts = LASTS.lock().expect("Hug lasts mutex");
    let lasts = lasts.get_or_insert_with(HashMap::new);
    let key = (x, y);
    let thislast = lasts.entry(key).or_default();
    let parse = |s: Vec<u8>| str_replace_shiftjis(&s, RET_STRIP, b"");
    let emitted = if !thislast.is_empty() && start_with_bytes(&text, thislast) {
        parse(text[thislast.len()..].to_vec())
    } else {
        parse(text.clone())
    };
    *thislast = text;
    buffer.assign_bytes(&emitted);
}

impl HookConfig {
    fn hug() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Hug",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(hug_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HugAdapter;

impl HugAdapter {
    pub const fn name(self) -> &'static str {
        "Hug"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = FILE_EVIDENCE
            .iter()
            .map(|p| FileEvidence::parse(p))
            .collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };

            let Some(push) =
                find_push_imm32_in_range(range, addr, range.base, range.base + range.bytes.len())
            else {
                continue;
            };

            let Some(func) = find_enclosing_aligned_function(range, push, MAX_FUNCTION_SIZE) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: func,
                config: HookConfig::hug(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(HugAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/hug.rs"]
mod tests;
