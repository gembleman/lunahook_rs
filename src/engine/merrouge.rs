use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub const TEXTOUT_MODULE: &str = "gdi32.dll";
pub const TEXTOUT_SYMBOL: &str = "TextOutA";

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

pub fn merrouge_text(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    use std::collections::HashSet;
    use std::sync::Mutex;
    static ADDRS: Mutex<Option<HashSet<usize>>> = Mutex::new(None);

    let addr = unsafe { context.read_stack_slot(4) }.unwrap_or(0);
    if addr == 0 {
        return;
    }

    let mut addrs = ADDRS.lock().expect("MerRouge dedup mutex");
    let addrs = addrs.get_or_insert_with(HashSet::new);
    if addrs.contains(&addr.wrapping_sub(4)) {
        return;
    }

    addrs.insert(addr);

    buffer.assign_bytes(&read_cstr(addr, 4096));
}

impl HookConfig {
    pub fn merrouge() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "MerRouge",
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
            filter: None,
            text_fun: Some(merrouge_text),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MerRougeAdapter;

impl MerRougeAdapter {
    pub const fn name(self) -> &'static str {
        "MerRouge"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        use super::check::FileEvidence;
        if super::check::check_file_all(
            input,
            &[
                FileEvidence::parse("bmp/*.pak"),
                FileEvidence::parse("cv/*.pcv"),
                FileEvidence::parse("scenario/*.txt"),
                FileEvidence::parse("SE/*.wav"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_export(input, None)
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        textout: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(textout) = textout else {
            return DiscoveryResult::NoMatch;
        };
        DiscoveryResult::Found(vec![HookCandidate {
            address: textout,
            config: HookConfig::merrouge(),
        }])
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/merrouge.rs"]
mod tests;
