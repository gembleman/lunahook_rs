use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_funcstart;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const SIG: &str = "8D 4F ?? FF 15 ?? ?? ?? ?? ?? 8D 8F ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 8D ?? ?? ?? ?? ?? ?? 8D 8F ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 8B ?? FF 15 ?? ?? ?? ??";

pub const SIG2: &str = "8b 75 08 83 fe 20 0f 84 ?? ?? ?? ?? 81 fe a0 00 00 00 0f 84 ?? ?? ?? ?? 81 fe 00 30 00 00 0f 84 ?? ?? ?? ??";

pub const SIG1_GATE: &str = "81 7d 08 11 30 00 00";

impl HookConfig {
    pub fn ages3res_t() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Ages3ResT",
            hook_type: HookType::CODEC_UTF16
                .union(HookType::USING_STRING)
                .union(HookType::FULL_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn ages3res_t2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Ages3ResT2",
            hook_type: HookType::CODEC_UTF16.union(HookType::USING_CHAR),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Utf16,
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
pub struct Ages3ResTAdapter;

impl Ages3ResTAdapter {
    pub const fn name(self) -> &'static str {
        "Ages3ResT"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("Ages3ResT.dll").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = self.hook(input);
        candidates.extend(self.hook_1(input));
        DiscoveryResult::from_candidates(candidates)
    }

    fn hook(self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };

                if let Some(func) = find_funcstart(range, addr, 0x100) {
                    candidates.push(HookCandidate {
                        address: func,
                        config: HookConfig::ages3res_t(),
                    });
                }
            }
        }
        candidates
    }

    fn hook_1(self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat_sig2 = BytePattern::must_parse(SIG2);
        let pat_gate = BytePattern::must_parse(SIG1_GATE);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_sig2.scan(&range.bytes) {
                let Some(func_addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|addr2| find_funcstart(range, addr2, 0x100))
                else {
                    continue;
                };

                let Some(func_off) = func_addr.checked_sub(range.base) else {
                    continue;
                };
                if func_off > offset {
                    continue;
                }
                if pat_gate.find(&range.bytes[func_off..offset]).is_none() {
                    continue;
                }
                candidates.push(HookCandidate {
                    address: func_addr,
                    config: HookConfig::ages3res_t2(),
                });
            }
        }
        candidates
    }
}

super::impl_engine_adapter!(Ages3ResTAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/ages3rest.rs"]
mod tests;
