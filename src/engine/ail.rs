use super::check::{FileEvidence, check_file_all, check_file_any};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const DISPATCHER_SIG: &str = "3C 66 74 ?? 3C 70 74 ?? 3C 73 74 ??";

const PROLOGUE_TAIL: &[u8] = &[0x90, 0x90, 0x83, 0xec];

impl HookConfig {
    pub fn ail1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AIL1",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 932 },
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
pub struct AilAdapter;

impl AilAdapter {
    pub const fn name(self) -> &'static str {
        "AIL"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let all = check_file_all(
            input,
            &[
                FileEvidence::parse("*.wa"),
                FileEvidence::parse("Gall*.da"),
                FileEvidence::parse("Pall*.da"),
                FileEvidence::parse("vall*.da"),
                FileEvidence::parse("sall.sn"),
                FileEvidence::parse("help\\*.ht"),
            ],
        );
        let dat = check_file_any(input, &[FileEvidence::parse("Gall*.dat")]);
        if all || dat {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(DISPATCHER_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };

                let back_range = match_address - range.base;
                if let Some(address) = super::config::resolve_scan_match(
                    AddressResolution::ReverseScanPrologue {
                        prologue: PROLOGUE_TAIL,
                        back_range,
                        constant: 2,
                    },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::ail1(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(AilAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/ail.rs"]
mod tests;
