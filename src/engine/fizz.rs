use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::reverse_find_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_filter_bytes};
use crate::params::HookType;
use crate::text::TextReadOptions;

const SIG_V1: &str = "55 8B EC 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 81 EC ?? ?? 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 F0 50 8D 45 F4 64 A3 00 00 00 00 89 4D ?? C7 45 ?? 00 00 00 00 C7 45 ?? 00 00 00 00 8D 4D ?? E8 ?? ?? ?? ??";
const SIG_V2: &str = "BA FF FE FE 7E 03 D0 83 F0 FF 33 C2 83 C1 04 A9 00 01 01 81 74 ??";

const ENTRY_SIG: &[u8] = &[0x8b, 0x4c, 0x24, 0x04];

impl HookConfig {
    pub fn fizz_v1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Fizz",
            hook_type: HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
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

    pub fn fizz_gsd() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "gsd",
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
            filter: Some(gsd_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn gsd_filter(buffer: &mut FilterBuffer, _hp: &crate::params::HookParam) {
    all_ascii_filter_bytes(buffer);
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FizzAdapter;

impl FizzAdapter {
    pub const fn name(self) -> &'static str {
        "Fizz"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check_file_all(
            input,
            &[
                FileEvidence::parse("data.gsp"),
                FileEvidence::parse("Image*.gsp"),
                FileEvidence::parse("bgm*.gsp"),
                FileEvidence::parse("se.gsp"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();

        let pat1 = BytePattern::must_parse(SIG_V1);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat1.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::fizz_v1(),
                    });
                }
            }
        }

        let entry = BytePattern::from_bytes_mask(ENTRY_SIG, &[u8::MAX; 4])
            .expect("gsd entry signature is 4 explicit bytes");
        let pat2 = BytePattern::must_parse(SIG_V2);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat2.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(func) = reverse_find_in_range(&entry, range, addr, 0x40) {
                    candidates.push(HookCandidate {
                        address: func,
                        config: HookConfig::fizz_gsd(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(FizzAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/fizz.rs"]
mod tests;
