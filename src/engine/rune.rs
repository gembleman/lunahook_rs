use super::check::{FileEvidence, check_file_all};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::MAX_FUNCTION_SIZE;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const RUNE1_SIG: &str = "8B 44 24 04 0F B6 08 8A 89 ?? ?? ?? ?? 80 E1 04 40 84 C9 74 ??";

const RUNE3_ANCHOR: &str = "6A 05 6A 01";

const RUNE3_SIGS: [&str; 3] = ["6A 00 6A 01 50", "6A 34 E8", "C1 E2 10 0B C2"];

impl HookConfig {
    pub fn rune() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "RUNE",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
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

    pub fn rune_stack1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "RUNE",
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
pub struct RuneAdapter;

impl RuneAdapter {
    pub const fn name(self) -> &'static str {
        "RUNE"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("vorbis.acm"),
                FileEvidence::parse("*d*.g*"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn discover_rune1(input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(RUNE1_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(address) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::rune(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_rune3(input: &dyn ScanInput) -> DiscoveryResult {
        let anchor = BytePattern::must_parse(RUNE3_ANCHOR);
        let sigs: Vec<BytePattern> = RUNE3_SIGS
            .iter()
            .map(|s| BytePattern::must_parse(s))
            .collect();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in anchor.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(start) = super::config::resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) else {
                    continue;
                };
                let start_idx = start - range.base;
                let window = &range.bytes[start_idx..offset];
                if sigs.iter().all(|sig| sig.find(window).is_some()) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: start,
                        config: HookConfig::rune_stack1(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        super::config::first_success(vec![
            Box::new(|| Self::discover_rune1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| Self::discover_rune3(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

super::impl_engine_adapter!(RuneAdapter, certain = false);

#[cfg(test)]
#[path = "../../tests/unit/engine/rune.rs"]
mod tests;
