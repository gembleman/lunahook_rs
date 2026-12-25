use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::reverse_find_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG: &str = "83 7B F8 17 75 ?? 68 FF 00 00 00 68 FF 00 00 00 68 FF 00 00 00 E8";

pub const DISCOVERY2_STAGE1_SIG: &str = "8b ?? ?? ?? ?? ?? 3d 81 40 00 00";

pub const DISCOVERY2_PROBE_SIG: &str = "83 be ?? ?? ?? ?? 1a 75 ?? b9 ff 00 00 00 8b d1 8b c1 e8";

const PROBE_BACK_RANGE: usize = 0x100;

pub static DISCOVERY2_STRPTR: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub fn discovery_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let ebx = context.ebx as u32;
    #[cfg(target_arch = "x86_64")]
    let ebx = context.rbx as u32;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let ebx = 0u32;

    let addr = ebx.wrapping_sub(4) as usize;
    let Some(ch) = crate::engine::safe_read::u16(addr) else {
        return;
    };
    buffer.assign_bytes(&[ch as u8, (ch >> 8) as u8]);
}

pub fn discovery2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let esi = context.esi as u32;
    #[cfg(target_arch = "x86_64")]
    let esi = context.rsi as u32;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let esi = 0u32;

    let addr = esi.wrapping_add(DISCOVERY2_STRPTR.load(std::sync::atomic::Ordering::Relaxed) as u32)
        as usize;
    let Some(ch) = crate::engine::safe_read::u16(addr) else {
        return;
    };
    buffer.assign_bytes(&[ch as u8, (ch >> 8) as u8]);
}

impl HookConfig {
    pub fn discovery() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "DISCOVERY",
            hook_type: HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ebx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(discovery_text_fun),
            line_separator: &[],
        }
    }

    pub fn discovery2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "DISCOVERY",
            hook_type: HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Esi),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(discovery2_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiscoveryAdapter;

impl DiscoveryAdapter {
    pub const fn name(self) -> &'static str {
        "DISCOVERY"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("BG.PD"),
                FileEvidence::parse("CG.PD"),
                FileEvidence::parse("CHIP.PD"),
                FileEvidence::parse("SE.PB"),
                FileEvidence::parse("STAND.PD"),
                FileEvidence::parse("VOICE.PB"),
                FileEvidence::parse("*.ID"),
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
        let pat = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::discovery(),
                    });
                }
            }
        }
        if !candidates.is_empty() {
            return DiscoveryResult::Found(candidates);
        }

        candidates = self.discovery2(input);
        DiscoveryResult::from_candidates(candidates)
    }

    fn discovery2(self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        use std::sync::atomic::Ordering;
        let mut candidates = Vec::new();
        let stage1 = BytePattern::must_parse(DISCOVERY2_STAGE1_SIG);
        let probe = BytePattern::must_parse(DISCOVERY2_PROBE_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in stage1.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(strptr) = read_i32_le(range.bytes.get(offset + 2..offset + 6)) else {
                    continue;
                };

                let Some(probe_addr) = reverse_find_in_range(&probe, range, addr, PROBE_BACK_RANGE)
                else {
                    continue;
                };
                DISCOVERY2_STRPTR.store(strptr as usize, Ordering::Relaxed);
                candidates.push(HookCandidate {
                    address: probe_addr,
                    config: HookConfig::discovery2(),
                });
            }
        }
        candidates
    }
}

fn read_i32_le(bytes: Option<&[u8]>) -> Option<i32> {
    Some(i32::from_le_bytes(bytes?.try_into().ok()?))
}

super::impl_engine_adapter!(DiscoveryAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/discovery.rs"]
mod tests;
