use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const PATTERN: &str = "64 A3 00 00 00 00 8B F9 8B 4D 08 33 DB 3B CB 74 40 8B C1 C7 45 E8 0F 00 00 00 89 5D E4 88 5D D4";

const ADDR_OFFSET: i64 = 0x00f64410 - 0x00f64435;

const PUSH_EBP: u8 = 0x55;

impl HookConfig {
    fn sideb() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SideB",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SideBAdapter;

impl SideBAdapter {
    pub const fn name(self) -> &'static str {
        "SideB"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::ResourceStr("side-B"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pattern = BytePattern::must_parse(PATTERN);
        for range in input.ranges() {
            let Some(off) = pattern.find(&range.bytes) else {
                continue;
            };
            let Some(match_addr) = range.base.checked_add(off) else {
                continue;
            };

            let hook_addr = if ADDR_OFFSET < 0 {
                match match_addr.checked_sub((-ADDR_OFFSET) as usize) {
                    Some(a) => a,
                    None => continue,
                }
            } else {
                match match_addr.checked_add(ADDR_OFFSET as usize) {
                    Some(a) => a,
                    None => continue,
                }
            };

            let Some(local) = hook_addr.checked_sub(range.base) else {
                continue;
            };
            if local >= range.bytes.len() {
                continue;
            }

            if range.bytes[local] != PUSH_EBP {
                continue;
            }
            return DiscoveryResult::Found(vec![HookCandidate {
                address: hook_addr,
                config: HookConfig::sideb(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(SideBAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/sideb.rs"]
mod tests;
