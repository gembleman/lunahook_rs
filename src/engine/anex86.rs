use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::process_basename;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    EngineAdapter, ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG: &str = "8A ?? 0C 8A ?? 0D";

const JIS_TABLE_H: [u8; 0x80] = [
    0x00, 0x81, 0x81, 0x82, 0x82, 0x83, 0x83, 0x84, 0x84, 0x85, 0x85, 0x86, 0x86, 0x87, 0x87, 0x88,
    0x88, 0x89, 0x89, 0x8a, 0x8a, 0x8b, 0x8b, 0x8c, 0x8c, 0x8d, 0x8d, 0x8e, 0x8e, 0x8f, 0x8f, 0x90,
    0x90, 0x91, 0x91, 0x92, 0x92, 0x93, 0x93, 0x94, 0x94, 0x95, 0x95, 0x96, 0x96, 0x97, 0x97, 0x98,
    0x98, 0x99, 0x99, 0x9a, 0x9a, 0x9b, 0x9b, 0x9c, 0x9c, 0x9d, 0x9d, 0x9e, 0x9e, 0xdf, 0xdf, 0xe0,
    0xe0, 0xe1, 0xe1, 0xe2, 0xe2, 0xe3, 0xe3, 0xe4, 0xe4, 0xe5, 0xe5, 0xe6, 0xe6, 0xe7, 0xe7, 0xe8,
    0xe8, 0xe9, 0xe9, 0xea, 0xea, 0xeb, 0xeb, 0xec, 0xec, 0xed, 0xed, 0xee, 0xee, 0xef, 0xef, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const JIS_TABLE_L: [u8; 0x80] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
    0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
    0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e,
    0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e,
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x00,
];

fn reg_ecx(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    let ecx = context.ecx;
    #[cfg(target_arch = "x86_64")]
    let ecx = (context.rcx as u32) as usize;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let ecx = 0usize;
    ecx
}

fn byte_at(base: usize, off: usize) -> u8 {
    crate::engine::safe_read::u8(base.wrapping_add(off)).unwrap_or(0)
}

fn anex86_encode(flag: u8, lb: u8, hb: u8) -> Option<Vec<u8>> {
    if flag != 0 {
        return None;
    }
    if hb == 0 {
        return Some(vec![0x01]);
    }
    if hb <= 0x7e && lb <= 0x7e {
        let low = if (hb & 1) == 0 {
            lb.wrapping_add(0x7e)
        } else {
            JIS_TABLE_L[lb as usize]
        };
        let high = JIS_TABLE_H[hb as usize];

        return Some(vec![high, low]);
    }
    None
}

pub fn anex86_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let ecx = reg_ecx(context);
    if ecx == 0 {
        return;
    }
    let flag = byte_at(ecx, 0x0e);
    let lb = byte_at(ecx, 0x0c);
    let hb = byte_at(ecx, 0x0d);
    if let Some(out) = anex86_encode(flag, lb, hb) {
        buffer.assign_bytes(&out);
    }
}

impl HookConfig {
    fn anex86() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Anex86",
            hook_type: HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(anex86_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Anex86Adapter;

impl Anex86Adapter {
    pub const fn name(self) -> &'static str {
        "Anex86"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if input
            .files()
            .iter()
            .any(|f| f.eq_ignore_ascii_case("anex86.exe"))
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let sig = BytePattern::must_parse(SIG);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            let mut cur = 0usize;
            while cur + sig.bytes().len() <= range.bytes.len() {
                let Some(off) = sig.find(&range.bytes[cur..]) else {
                    break;
                };
                let raw = cur + off;
                let Some(addr) = range.base.checked_add(raw) else {
                    break;
                };

                let target = if raw >= 2 {
                    let prefix = range.bytes[raw - 2];
                    if prefix == 0x33 || prefix == 0x31 {
                        addr - 2
                    } else {
                        addr
                    }
                } else {
                    addr
                };
                candidates.push(HookCandidate {
                    address: target,
                    config: HookConfig::anex86(),
                });
                cur = raw + 1;
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

impl EngineAdapter for Anex86Adapter {
    type Candidate = HookCandidate;

    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn is_engine_certain(&self) -> bool {
        (*self).is_engine_certain()
    }

    fn discover(&self, input: &dyn ScanInput) -> DiscoveryResult {
        (*self).discover(input)
    }

    fn detect_with_scan(&self, input: &dyn ScanInput) -> Option<DetectionResult> {
        super::require_arch!(input, Architecture::X86, DetectionResult, option);
        let process = input.process_name()?;
        let basename = process_basename(process).to_ascii_lowercase();
        if basename.contains("anex86") {
            Some(DetectionResult::Match)
        } else {
            None
        }
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/anex86.rs"]
mod tests;
