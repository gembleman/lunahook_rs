use std::sync::atomic::{AtomicBool, Ordering};

use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;

pub const FILE_EVIDENCE: &[&str] = &["bg", "bgm", "ev", "obj", "se", "system", "text", "voice"];

const SIG_NAME: &str = "8b 54 24 0c 83 ec 18 8a 02 55 84 c0 8b e9 0f 84 ?? ?? ?? ?? 8b 4c 24 2c 53 81 e1 00 00 00 ff 56";

const SIG_SCENARIO: &str = "83 ec 20 8b 44 24 28 53 8b d9 55 8b 4c 24 ?? 8b 6c 24 ?? 83 c1 04 56 57 89 44 24 ?? 89 4c 24 ?? c7 44 24 14 20 00 00 00";

const NAME_OFFSET: i32 = 0xc;

static NAME_FLAG: AtomicBool = AtomicBool::new(false);

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

fn read_u32(addr: usize) -> usize {
    crate::engine::safe_read::u32(addr).unwrap_or(0) as usize
}

pub fn gluer_name_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes().len() > 2 && NAME_FLAG.swap(false, Ordering::Relaxed) {
    } else {
        buffer.clear();
    }
}

pub fn gluer_scenario_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static LAST: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
    let s = buffer.as_bytes().to_vec();
    let dup = LAST.lock().map(|last| *last == s).unwrap_or(false);
    if dup {
        buffer.clear();
        return;
    }
    if let Ok(mut last) = LAST.lock() {
        *last = s.clone();
    }
    NAME_FLAG.store(true, Ordering::Relaxed);
    let cleaned = re_sub_bytes(&s, r"\n(\x81\x40)*", "");
    buffer.assign_bytes(&cleaned);
}

pub fn gluer_scenario_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(a4) = (unsafe { context.read_stack_slot(3) }) else {
        return;
    };
    if a4 == 0 {
        return;
    }
    let mut out: Vec<u8> = Vec::new();

    let mut entry = a4.wrapping_add(4);
    for _ in 0..32 {
        let head = read_u32(entry);
        if head != 0 {
            let mut node = head;
            let mut guard = 0usize;
            while guard < 0x1000 {
                guard += 1;
                let next = read_u32(node);
                let text = read_u32(node.wrapping_add(8));
                out.extend_from_slice(&read_cstr(text, 4096));
                if next == 0 {
                    break;
                }
                node = next;
            }
        }
        out.push(b'\n');
        entry = entry.wrapping_add(28);
    }
    buffer.assign_bytes(&out);
}

impl HookConfig {
    pub fn gluer_name() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GLuer",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(NAME_OFFSET),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(gluer_name_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn gluer_scenario() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GLuer",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(gluer_scenario_filter),
            text_fun: Some(gluer_scenario_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GluerAdapter;

impl GluerAdapter {
    pub const fn name(self) -> &'static str {
        "GLuer"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(FILE_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let first_match = |sig: &BytePattern| {
            input
                .ranges()
                .iter()
                .filter(|r| r.executable)
                .find_map(|range| sig.find(&range.bytes).map(|off| range.base + off))
        };
        let Some(name_addr) = first_match(&BytePattern::must_parse(SIG_NAME)) else {
            return DiscoveryResult::NoMatch;
        };
        let mut candidates = vec![HookCandidate {
            address: name_addr,
            config: HookConfig::gluer_name(),
        }];

        if let Some(scenario_addr) = first_match(&BytePattern::must_parse(SIG_SCENARIO)) {
            candidates.push(HookCandidate {
                address: scenario_addr,
                config: HookConfig::gluer_scenario(),
            });
        }
        DiscoveryResult::Found(candidates)
    }
}

super::impl_engine_adapter!(GluerAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/gluer.rs"]
mod tests;
