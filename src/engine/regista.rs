use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{find_funcstart, reverse_find_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;
use crate::text::TextReadOptions;

const SJIS_SIG: &str = "80 F9 81 ?? ?? 80 F9 9F ?? ?? 80 F9 E0 ?? ?? 80 F9 FC";

const CC_BOUNDARY: &str = "CC CC CC CC";

const HEADER: &str = "8B 15 ?? ?? ?? ?? 8A 0A";

const REVERSE_WINDOW: usize = 0x40;

const OLD_SIG: &str = "8A 10 83 C0 04 83 C1 04 84 D2 74";

const FUNCSTART_WINDOW: usize = 0x40;

pub fn regista2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let out = re_sub_bytes(buffer.as_bytes(), r"%[Nn]", "");
    buffer.assign_bytes(&out);
}

impl HookConfig {
    pub fn regista_old() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Regista",
            hook_type: HookType::empty(),
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn regista2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Regista2",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(regista2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RegistaAdapter;

impl RegistaAdapter {
    pub const fn name(self) -> &'static str {
        "Regista"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("data\\*.afs").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn old(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(OLD_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) = find_funcstart(range, addr, FUNCSTART_WINDOW) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: function,
                    config: HookConfig::regista_old(),
                });
            }
        }
        candidates
    }

    fn sjs_strategy(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(SJIS_SIG);
        let boundary = BytePattern::must_parse(CC_BOUNDARY);
        let header = BytePattern::must_parse(HEADER);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };

                let Some(boundary_addr) =
                    reverse_find_in_range(&boundary, range, addr, REVERSE_WINDOW)
                else {
                    continue;
                };
                let mut hook_addr = boundary_addr;

                let Some(boundary_idx) = boundary_addr.checked_sub(range.base) else {
                    continue;
                };
                let end = boundary_idx + 6 + HEADER_BYTES;
                if end <= range.bytes.len() && header.matches(&range.bytes[boundary_idx + 6..end]) {
                    let Some(advanced) = hook_addr.checked_add(6) else {
                        continue;
                    };
                    hook_addr = advanced;
                }
                candidates.push(HookCandidate {
                    address: hook_addr,
                    config: HookConfig::regista2(),
                });
            }
        }
        candidates
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sjs = Self::sjs_strategy(input);
        if !sjs.is_empty() {
            return DiscoveryResult::Found(sjs);
        }
        let old = Self::old(input);
        DiscoveryResult::from_candidates(old)
    }
}

const HEADER_BYTES: usize = 7;

super::impl_engine_adapter!(RegistaAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/regista.rs"]
mod tests;
