use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const SIG: &str = "8A 08 80 F9 80 0F 84 ?? ?? ?? ?? 33 F6 89 ?? ?? ?? ?? 89 ?? ?? ?? ?? 8B DA 85 FF 74 ?? 80 F9 81 72 ?? 80 F9 9F 76 ?? 80 F9 E0 72 ?? 80 F9 FC 77 ??";

const FUNC_BACK: usize = 0x100;

fn aligned_funcstart(range: &ScanRange, addr: usize, back_range: usize) -> Option<usize> {
    let start = addr & !0xfusize;

    let end = start.saturating_sub(back_range);
    let mut i = start;
    while i >= end {
        let Some(idx) = i.checked_sub(range.base) else {
            break;
        };
        if idx + 3 <= range.bytes.len() && &range.bytes[idx..idx + 3] == b"\x55\x8b\xec" {
            return Some(i);
        }

        i = i.wrapping_sub(0x10);
    }
    None
}

impl HookConfig {
    fn aksys_games() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AksysGames",
            hook_type: HookType::USING_STRING,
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
pub struct AksysGamesAdapter;

impl AksysGamesAdapter {
    pub const fn name(self) -> &'static str {
        "AksysGames"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::ResourceStr("Aksys Games"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };

            let Some(func) = aligned_funcstart(range, addr, FUNC_BACK) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: func,
                config: HookConfig::aksys_games(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(AksysGamesAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/aksys_games.rs"]
mod tests;
