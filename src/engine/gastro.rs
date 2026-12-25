use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_xref_reverse_check_call_op,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_between_bytes, string_filter_bytes};
use crate::params::{HookParam, HookType};

const SIG: &str = "8B 4C 24 0C 57 85 C9 74 ?? 56 53 8B D9 8B 74 ??";

pub const SIG2: &str = "8b 54 24 04 8a 02 3c 81 72 ?? 3c 9f 76 ?? 3c e0 72 ?? 3c fc";

pub fn gastro_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_between_bytes(buffer, b"#", b"#");
    string_filter_bytes(buffer, b"\\c");
}

impl HookConfig {
    pub fn gastro() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GASTRO",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(gastro_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn gastro2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GASTRO",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(gastro_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GastroAdapter;

impl GastroAdapter {
    pub const fn name(self) -> &'static str {
        "GASTRO"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("BMPDATA.ARC"),
                FileEvidence::parse("MIDDATA.ARC"),
                FileEvidence::parse("SCRDATA.ARC"),
                FileEvidence::parse("SYSDATA.ARC"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = self.attach_function2(input);
        if candidates.is_empty() {
            candidates = self.attach_function1(input);
        }
        DiscoveryResult::from_candidates(candidates)
    }

    fn attach_function1(self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::gastro(),
                    });
                }
            }
        }
        candidates
    }

    fn attach_function2(self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        let pat = BytePattern::must_parse(SIG2);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };

                let mut addrs = Vec::new();
                for xref_range in input.ranges().iter().filter(|r| r.executable) {
                    addrs.extend(find_xref_reverse_check_call_op(xref_range, addr, 0xe8));
                }

                if addrs.len() != 3 {
                    continue;
                }

                let enclosing = range_of(input, addrs[0]).and_then(|owner| {
                    find_enclosing_aligned_function(owner, addrs[0], MAX_FUNCTION_SIZE)
                });
                let Some(func) = enclosing else {
                    continue;
                };
                return vec![HookCandidate {
                    address: func,
                    config: HookConfig::gastro2(),
                }];
            }
        }
        Vec::new()
    }
}

fn range_of(input: &dyn ScanInput, addr: usize) -> Option<&super::ScanRange> {
    input
        .ranges()
        .iter()
        .find(|r| addr >= r.base && addr < r.base + r.bytes.len())
}

super::impl_engine_adapter!(GastroAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/gastro.rs"]
mod tests;
