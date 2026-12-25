use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::find_call_address;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub const IS_DBCS_LEAD_SYMBOL: &str = "IsDBCSLeadByte";

pub const IS_DBCS_LEAD_MODULE: &str = "kernel32.dll";

const CALLER_START_OFFSET: usize = 0x1000;

const OLD_MARKER: u16 = 0x51c3;

pub fn rre_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let (a, b) = (context.eax as u32, context.edx as u32);
    #[cfg(target_arch = "x86_64")]
    let (a, b) = (context.rax as u32, context.rdx as u32);
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let (a, b) = (0u32, 0u32);

    let addr = a.wrapping_add(b) as usize;
    let Some(ch) = crate::engine::safe_read::u16(addr) else {
        return;
    };
    buffer.assign_bytes(&[ch as u8, (ch >> 8) as u8]);
}

impl HookConfig {
    fn rre_config() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "RRE",
            hook_type: HookType::NO_CONTEXT
                .union(HookType::DATA_INDIRECT)
                .union(HookType::USING_CHAR),
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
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

    pub fn rre() -> Self {
        Self {
            ..Self::rre_config()
        }
    }

    pub fn rre_old() -> Self {
        Self {
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                ..Self::rre_config().extraction
            },
            text_fun: Some(rre_text_fun),
            ..Self::rre_config()
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RreAdapter;

impl RreAdapter {
    pub const fn name(self) -> &'static str {
        "RRE"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("rrecfg.rcf").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_export(input, None)
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        is_dbcs_lead_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(is_dbcs) = is_dbcs_lead_addr else {
            return DiscoveryResult::NoMatch;
        };
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(addr) = find_call_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                is_dbcs,
                CALLER_START_OFFSET,
                0,
            ) else {
                continue;
            };

            let idx = addr.wrapping_sub(range.base);
            let old_layout = idx >= 2
                && u16::from_le_bytes(
                    range.bytes[idx - 2..idx]
                        .try_into()
                        .expect("2-byte marker read"),
                ) != OLD_MARKER;
            candidates.push(HookCandidate {
                address: addr,
                config: if old_layout {
                    HookConfig::rre_old()
                } else {
                    HookConfig::rre()
                },
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/rre.rs"]
mod tests;
