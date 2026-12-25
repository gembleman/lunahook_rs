use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils;
use crate::text::TextReadOptions;
use std::sync::Mutex;

const FILE_EVIDENCE: &str = "archive";

const SIG: &str = "84 C0 0F 84 ?? ?? ?? ?? 3C 81 72 ?? 3C A0 72 ?? 3C E0 72 ?? 3C FF 73 ?? 8B 0F 8B C1 C1 F8 08 0F B6 F0 0F B6 C1 C1 E0 08 0B F0 83 C7 02 B8 01 00 00 00 EB ??";

pub fn lizardfilter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let s = buffer.as_bytes();
    let last = LAST.lock().expect("LizardFactory filter mutex");

    if stringutils::end_with_bytes(last.as_slice(), s) {
        buffer.clear();
        return;
    }
    drop(last);
    let s = stringutils::str_replace_bytes(s, b"\r", b"");
    let s = stringutils::str_replace_bytes(&s, b"\n", b"");
    *LAST.lock().expect("LizardFactory filter mutex") = s.clone();
    buffer.assign_bytes(&s);
}

impl HookConfig {
    fn lizardfactory() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "LizardFactory",
            hook_type: HookType::USING_STRING | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(lizardfilter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LizardFactoryAdapter;

impl LizardFactoryAdapter {
    pub const fn name(self) -> &'static str {
        "LizardFactory"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if input
            .files()
            .iter()
            .any(|f| f.eq_ignore_ascii_case(FILE_EVIDENCE))
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(off) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(off) else {
                continue;
            };

            let Some(faddr) = find_enclosing_aligned_function(range, addr, 0x20) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: faddr,
                config: HookConfig::lizardfactory(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(LizardFactoryAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/lizardfactory.rs"]
mod tests;
