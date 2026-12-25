use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_funcstart;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::{start_with_bytes, str_replace_shiftjis};
use crate::text::TextReadOptions;

const GATE_FILES: &[&str] = &[
    "back.usi",
    "battle.usi",
    "bgm.usi",
    "intermission.usi",
    "scenario.usi",
    "status.usi",
    "system.usi",
    "title.usi",
];

const SIG: &str = "80 7D E7 25 75 0F 8A 17 47 88 55 E7 80 FA 25 0F 85 ?? ?? ?? ??";

const FUNCSTART_BACK: usize = 0x100;

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

pub fn gj_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let Some(ptr) = (unsafe { context.read_stack_slot(3) }) else {
        return;
    };
    if ptr == 0 {
        return;
    }
    let raw = read_cstr(ptr, 4096);

    if !start_with_bytes(&raw, b"name ") && !start_with_bytes(&raw, b"main ") {
        return;
    }

    *split = Some(raw[0] as usize);
    let rest = raw[5..].to_vec();
    let cleaned = str_replace_shiftjis(&rest, b"@n", b"");
    buffer.assign_bytes(&cleaned);
}

impl HookConfig {
    pub fn gj() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GJ",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(gj_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GjAdapter;

impl GjAdapter {
    pub const fn name(self) -> &'static str {
        "GJ"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = GATE_FILES.iter().map(|p| FileEvidence::parse(p)).collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(function) = find_funcstart(range, addr, FUNCSTART_BACK) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: function,
                        config: HookConfig::gj(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(GjAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/gj.rs"]
mod tests;
