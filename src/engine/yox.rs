use super::check::{CheckBy, check};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, StackSlot, X64StackSlot, resolve_scan_match,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::{TextDecodeError, TextReadOptions};
const SIGNATURE: [u8; 8] = [0x48, 0x8b, 0x0f, 0x48, 0x8d, 0x54, 0x24, 0x50];

impl HookConfig {
    pub const fn yox() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "yox64",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X64(X64StackSlot(26))),
                SourceEncoding::Ansi { codepage: 0 },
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ExtractionError {
    #[error("unsupported architecture {actual:?}; requires {required:?}")]
    UnsupportedArchitecture {
        required: Architecture,
        actual: Architecture,
    },
    #[error("YOX extraction has no captured runtime stack")]
    NullStack,
    #[error("YOX raw text read failed: {0:?}")]
    Read(TextDecodeError),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct YoxAdapter;

impl YoxAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "yox64"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("base/*.dat")
    }

    pub fn signature(self) -> BytePattern {
        BytePattern::from_bytes_mask(&SIGNATURE, &[u8::MAX; SIGNATURE.len()])
            .expect("YOX signature is a non-empty exact pattern")
    }

    pub const fn config(self) -> HookConfig {
        HookConfig::yox()
    }

    pub const fn resolution(self) -> AddressResolution {
        AddressResolution::MatchOffset
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn detected(self, input: &dyn DetectionInput) -> bool {
        self.detect(input) == DetectionResult::Match
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let pattern = self.signature();
        for range in input.ranges().iter().filter(|range| range.executable) {
            for offset in pattern.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(address) = resolve_scan_match(self.resolution(), range, match_address)
                else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: self.config(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    pub unsafe fn extract_ansi_bytes(
        self,
        context: &HookContext,
        options: TextReadOptions,
    ) -> Result<Vec<u8>, ExtractionError> {
        if Architecture::host() != Architecture::X64 {
            return Err(ExtractionError::UnsupportedArchitecture {
                required: Architecture::X64,
                actual: Architecture::host(),
            });
        }

        let Some(StackSlot::X64(slot)) = self.config().extraction.source.stack_slot() else {
            return Err(ExtractionError::NullStack);
        };
        let pointer = unsafe { context.read_stack_slot(slot.0) }
            .ok_or(ExtractionError::NullStack)? as *const u8;
        unsafe { crate::text::TextBuffer::copy_bytes_ptr(pointer, options) }
            .map_err(ExtractionError::Read)
    }

    pub fn extraction_spec(self) -> ExtractionSpec {
        self.config().extraction
    }
}

super::impl_engine_adapter!(YoxAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/yox.rs"]
mod tests;
