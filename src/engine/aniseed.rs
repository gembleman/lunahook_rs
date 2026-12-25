use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_iat_call_or_mov, find_import_entry,
    main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;
use std::sync::Mutex;

const FILE_EVIDENCE: [&str; 7] = [
    "bg/*.sg",
    "chr/*.sg",
    "event/*.sg",
    "music/*.px",
    "oneshot/*.px",
    "script/*.kaf",
    "system/*.sg",
];

pub const TEXTOUT_MODULE: &str = "gdi32.dll";
pub const TEXTOUT_SYMBOL: &str = "TextOutA";

const CHECK_SIG: &str =
    "8A 01 A8 80 74 ?? 3C A0 73 ?? 25 FF 00 00 00 2D 80 00 00 00 33 D2 8A 51 01 8A F0";

pub fn aniseed_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static LAST_LEFT: Mutex<bool> = Mutex::new(false);
    let s = buffer.as_bytes();
    if s == b"\x81\x75" {
        *LAST_LEFT.lock().expect("aniseed filter mutex") = true;
        return;
    }
    let mut last = LAST_LEFT.lock().expect("aniseed filter mutex");
    if *last && s == b"\x81\x76" {
        buffer.clear();
    }
    *last = false;
}

impl HookConfig {
    fn aniseed() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AniSeed",
            hook_type: HookType::USING_CHAR | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 932 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(aniseed_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AniSeedAdapter;

impl AniSeedAdapter {
    pub const fn name(self) -> &'static str {
        "AniSeed"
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

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        textout: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(textout) = textout else {
            return DiscoveryResult::NoMatch;
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(slot) = find_import_entry(main_ranges, module_base, textout) else {
            return DiscoveryResult::NoMatch;
        };
        let check = BytePattern::must_parse(CHECK_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(addr) = find_iat_call_or_mov(range, slot, None) else {
                continue;
            };

            let Some(faddr) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
            else {
                continue;
            };

            let (Some(fidx), Some(aidx)) =
                (faddr.checked_sub(range.base), addr.checked_sub(range.base))
            else {
                continue;
            };
            if fidx >= aidx || check.find(&range.bytes[fidx..aidx]).is_none() {
                continue;
            }
            return DiscoveryResult::Found(vec![HookCandidate {
                address: faddr,
                config: HookConfig::aniseed(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/aniseed.rs"]
mod tests;
