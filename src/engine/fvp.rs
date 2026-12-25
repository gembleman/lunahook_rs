use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_ansi;

pub const FVP_SIG: &str = "53 EB 06 8D 9B 00 00 00 00";

pub const FVP_FALLBACK_SIG: &str = "99 83 e2 1f 03 c2 be 01 00 00 00 c1 f8 05 d3 e6";

const BEFORE_DWORD_SIG: u32 = 0x550c_ec83;

const MAXIMUM_FUNCTION_SIZE: usize = 0x800;

fn find_enclosing_function_before_dword(
    range: &ScanRange,
    start: usize,
    back_range: usize,
    sig: u32,
    step: usize,
) -> Option<usize> {
    let mut i = start & !0xf;
    let boundary = i.wrapping_sub(back_range);
    while i > boundary {
        let idx = i.checked_sub(range.base)?;
        if idx < 4 {
            return None;
        }
        let dword = u32::from_le_bytes(range.bytes[idx - 4..idx].try_into().expect("4-byte slice"));
        if dword == sig {
            return Some(i - 4);
        }
        if i < step {
            return None;
        }
        i -= step;
    }
    None
}

pub fn fvp_ruby_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let bytes = re_sub_ansi(buffer.as_bytes(), hp, r"\[.+?\|(.+?)\]", Some(1));
    buffer.assign_bytes(&bytes);
}

impl HookConfig {
    pub fn embed_fvp() -> Self {
        Self::scenario_hook(true)
    }

    pub fn embed_fvp_lstrlen() -> Self {
        Self::scenario_hook(false)
    }

    fn scenario_hook(embed_able: bool) -> Self {
        let mut hook_type = HookType::USING_STRING
            | HookType::EMBED_AFTER_NEW
            | HookType::EMBED_DYNA_SJIS
            | HookType::FULL_STRING;
        if embed_able {
            hook_type |= HookType::EMBED_ABLE;
        }
        Self {
            architecture: Architecture::X86,
            name: "EmbedFVP",
            hook_type,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(fvp_ruby_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FvpAdapter;

pub const LSTRLENA_MODULE: &str = "kernel32.dll";
pub const LSTRLENA_SYMBOL: &str = "lstrlenA";

impl FvpAdapter {
    pub const fn name(self) -> &'static str {
        "FVP"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("*.hcb")
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("*.hcb").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_exports(input, None)
    }

    pub fn discover_with_exports(
        self,
        input: &dyn ScanInput,
        exports: Option<&dyn ExportInput>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let pat = BytePattern::must_parse(FVP_SIG);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(fn_addr) = find_enclosing_function_before_dword(
                    range,
                    match_addr,
                    MAXIMUM_FUNCTION_SIZE,
                    BEFORE_DWORD_SIG,
                    1,
                ) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: fn_addr,
                    config: HookConfig::embed_fvp(),
                });
            }
        }
        if !candidates.is_empty() {
            return DiscoveryResult::Found(candidates);
        }

        let fallback_pat = BytePattern::must_parse(FVP_FALLBACK_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if fallback_pat.find(&range.bytes).is_some()
                && let Some(target) = exports.and_then(|exp| {
                    exp.exports().iter().find(|e| {
                        e.module.eq_ignore_ascii_case(LSTRLENA_MODULE)
                            && e.symbol == LSTRLENA_SYMBOL
                    })
                })
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: target.address,
                    config: HookConfig::embed_fvp_lstrlen(),
                }]);
            }
        }

        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(FvpAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/fvp.rs"]
mod tests;
