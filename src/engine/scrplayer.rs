use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    CALLER_SEARCH_SIZE, MAX_FUNCTION_SIZE, MEMORY_PADDING_OFFSET, find_caller_address,
    find_enclosing_aligned_function,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

pub const SCRPLAYER_CHECK: &str = "83 F8 20 74 ?? 3D 40 81 00 00 74 ??";

pub const SCRPLAYER2_SIG: &str = "51 56 8B 74 24 20 8A 06 84 C0 89 4C 24 04 0F 84 ?? ?? ?? ??";

pub fn scrplayer_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static IDX: AtomicUsize = AtomicUsize::new(0);
    if IDX.fetch_add(1, Ordering::Relaxed) % 2 == 1 {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn scrplayer() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ScrPlayer",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(scrplayer_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn scrplayer2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ScrPlayer2",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScrPlayerAdapter;

impl ScrPlayerAdapter {
    pub const fn name(self) -> &'static str {
        "ScrPlayer"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("ScrPlayer.exe")
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("ScrPlayer.exe").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        glyph_outline_a: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(glyph) = glyph_outline_a else {
            return DiscoveryResult::NoMatch;
        };
        let pat = BytePattern::must_parse(SCRPLAYER_CHECK);

        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(func) = find_caller_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                glyph,
                0x9090_9090,
                CALLER_SEARCH_SIZE,
                MEMORY_PADDING_OFFSET,
            ) else {
                continue;
            };
            let Some(func) = func.checked_add(4) else {
                continue;
            };

            let Some(offset) = pat.find(&range.bytes) else {
                continue;
            };
            let Some(match_addr) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(addr) = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            if addr != func {
                return DiscoveryResult::NoMatch;
            }
            return DiscoveryResult::Found(vec![HookCandidate {
                address: func,
                config: HookConfig::scrplayer(),
            }]);
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SCRPLAYER2_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::scrplayer2(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(ScrPlayerAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/scrplayer.rs"]
mod tests;
