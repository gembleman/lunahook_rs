use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::{find_funcstart, find_push_imm32_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::ithsys::is_shiftjis_lead_byte;
use crate::params::{HookParam, HookType};

const FRAME_SKIP: &[u8] = b"FrameSkip = ";

pub fn diskdream_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if let Some(&first) = buffer.as_bytes().first()
        && !is_shiftjis_lead_byte(first)
    {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn diskdream() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Diskdream",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage: 932 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(diskdream_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiskdreamAdapter;

impl DiskdreamAdapter {
    pub const fn name(self) -> &'static str {
        "Diskdream"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("system.har"),
                FileEvidence::parse("Graphic.har"),
                FileEvidence::parse("wave*.har"),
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
        let pat = BytePattern::from_bytes_mask(FRAME_SKIP, &vec![u8::MAX; FRAME_SKIP.len()])
            .expect("FrameSkip constant is non-empty");
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(const_addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let range_end = range.base.checked_add(range.bytes.len()).unwrap_or(0);
                let Some(push_addr) =
                    find_push_imm32_in_range(range, const_addr, range.base, range_end)
                else {
                    continue;
                };
                let Some(func_start) = find_funcstart(range, push_addr, 0x100) else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: func_start,
                    config: HookConfig::diskdream(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(DiskdreamAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/diskdream.rs"]
mod tests;
