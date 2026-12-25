use super::check::FileEvidence;
#[cfg(target_arch = "x86")]
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
#[cfg(target_arch = "x86")]
use crate::params::HookType;
#[cfg(target_arch = "x86")]
use crate::text::TextReadOptions;

pub const FILE_EVIDENCE: &str = "igs_sample.exe";

pub const GLYPH_W_MODULE: &str = "gdi32.dll";
pub const GLYPH_W_SYMBOL: &str = "GetGlyphOutlineW";

#[cfg(target_arch = "x86")]
const CALL_SCAN_LIMIT: usize = 0x1000;

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

#[cfg(target_arch = "x86")]
impl HookConfig {
    fn irongamesystem_glyph_trigger() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "IronGameSystem",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

fn irongamesystem_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    #[cfg(target_arch = "x86")]
    {
        const CALL_OPCODE: u8 = 0xe8;
        const CALL_LEN: usize = 5;
        const ENTRY_OFFSET_IN_FRAME: usize = 4;
        let ebp = context.hook().ebp;
        let Some(frame) = crate::engine::safe_read::u32(ebp) else {
            return TriggerOutcome::Miss;
        };
        let Some(entry) =
            crate::engine::safe_read::u32((frame as usize).wrapping_add(ENTRY_OFFSET_IN_FRAME))
        else {
            return TriggerOutcome::Miss;
        };
        let Some(offset) =
            crate::engine::safe_read::find_byte(entry as usize, CALL_OPCODE, CALL_SCAN_LIMIT)
        else {
            return TriggerOutcome::Miss;
        };
        let call_address = (entry as usize).wrapping_add(offset);
        let Some(rel) = crate::engine::safe_read::u32(call_address.wrapping_add(1)) else {
            return TriggerOutcome::Miss;
        };
        let target = call_address
            .wrapping_add(CALL_LEN)
            .wrapping_add(rel as usize);
        context.install(HookCandidate {
            address: target,
            config: HookConfig::irongamesystem_glyph_trigger(),
        });
        TriggerOutcome::Matched
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = context;
        TriggerOutcome::Miss
    }
}

pub fn irongamesystem_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        GLYPH_W_MODULE,
        GLYPH_W_SYMBOL,
        TriggerRearmPolicy::OnInstallFailure,
        irongamesystem_trigger,
    )
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IrongamesystemAdapter;

impl IrongamesystemAdapter {
    pub const fn name(self) -> &'static str {
        "IronGameSystem"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse(FILE_EVIDENCE).matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/irongamesystem.rs"]
mod tests;
