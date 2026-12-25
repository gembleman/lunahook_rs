use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{find_funcstart, find_iat_call_or_mov_all, find_import_entry, main_module_base};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::params::HookType;
use crate::text::TextReadOptions;

const FUNC_BACK: usize = 0x280;

const COMPARATOR: &[u8] = &[0x3d, 0x5c, 0x6e, 0x00, 0x00];

pub const TEXTOUT_MODULE: &str = "gdi32.dll";
pub const TEXTOUT_SYMBOL: &str = "TextOutA";

const FILE_EVIDENCE: [&str; 8] = [
    "Data01",
    "Data02",
    "Grphic",
    "ih_ed",
    "ih_op",
    "SE",
    "Voice",
    "PCM/*.mp3",
];

fn find_ff15_dispatch_all(range: &ScanRange, slot: usize) -> Vec<usize> {
    find_iat_call_or_mov_all(range, slot)
        .into_iter()
        .filter(|&addr| {
            let Some(idx) = addr.checked_sub(range.base) else {
                return false;
            };
            range.bytes.get(idx..idx + 2) == Some(&[0xff, 0x15])
        })
        .collect()
}

impl HookConfig {
    fn azurite() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Azurite",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT
                | HookType::EMBED_AFTER_NEW,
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
pub struct AzuriteAdapter;

impl AzuriteAdapter {
    pub const fn name(self) -> &'static str {
        "Azurite"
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
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for addr in find_ff15_dispatch_all(range, slot) {
                let Some(faddr) = find_funcstart(range, addr, FUNC_BACK) else {
                    continue;
                };

                let Some(fidx) = faddr.checked_sub(range.base) else {
                    continue;
                };
                let Some(aidx) = addr.checked_sub(range.base) else {
                    continue;
                };
                if fidx > aidx {
                    continue;
                }
                let body = &range.bytes[fidx..aidx];
                if !find_comparator(body) {
                    continue;
                }
                candidates.push(HookCandidate {
                    address: faddr,
                    config: HookConfig::azurite(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn find_comparator(body: &[u8]) -> bool {
    body.windows(COMPARATOR.len()).any(|w| w == COMPARATOR)
}
#[cfg(test)]
#[path = "../../tests/unit/engine/azurite.rs"]
mod tests;
