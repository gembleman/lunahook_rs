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
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const DRAWTEXTA_MODULE: &str = "gdi32.dll";
pub const DRAWTEXTA_SYMBOL: &str = "DrawTextA";

const FILE_EVIDENCE: [&str; 4] = ["bgm.bin", "cg.bin", "se.bin", "vo.bin"];

const SIG1: &str = "68 00 04 00 00";
const SIG2: &str = "FF D6";
const SIG3: &str = "68 00 01 00 00";
const SIG4: &str = "FF D6";

const WINDOW: usize = 0x40;

impl HookConfig {
    pub fn speed() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Speed",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SpeedAdapter;

impl SpeedAdapter {
    pub const fn name(self) -> &'static str {
        "Speed"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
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
        drawtexta_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(drawtexta) = drawtexta_addr else {
            return DiscoveryResult::NoMatch;
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(drawtexta) = find_import_entry(main_ranges, module_base, drawtexta) else {
            return DiscoveryResult::NoMatch;
        };
        let sigs = [
            BytePattern::must_parse(SIG1),
            BytePattern::must_parse(SIG2),
            BytePattern::must_parse(SIG3),
            BytePattern::must_parse(SIG4),
        ];
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(mut cur) = find_iat_call_or_mov(range, drawtexta, Some(0x35)) else {
                continue;
            };

            let mut ok = true;
            for sig in &sigs {
                let Some(next) = find_in_window(range, cur, sig) else {
                    ok = false;
                    break;
                };
                cur = next;
            }
            if !ok {
                continue;
            }
            let Some(address) = find_enclosing_aligned_function(range, cur, MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::speed(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

fn find_in_window(range: &ScanRange, start: usize, pattern: &BytePattern) -> Option<usize> {
    let rel = start.checked_sub(range.base)?;
    if rel >= range.bytes.len() {
        return None;
    }
    let window_end = rel.saturating_add(WINDOW).min(range.bytes.len());
    let sub = &range.bytes[rel..window_end];
    let offset = pattern.find(sub)?;
    range.base.checked_add(rel + offset)
}

#[cfg(test)]
#[path = "../../tests/unit/engine/speed.rs"]
mod tests;
