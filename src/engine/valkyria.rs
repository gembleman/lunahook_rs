use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    find_iat_call_or_mov, find_import_entry, main_module_base, reverse_find_in_range_aligned,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const TEXT_EXTENT_SYMBOL: &str = "GetTextExtentPoint32A";

pub const TEXT_EXTENT_MODULE: &str = "gdi32.dll";

const GATE_FILE: &str = "data0*-00.dat";

const SEH_START: &str =
    "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 81 EC ?? ?? ?? ?? A1 ?? ?? ?? ??";

pub fn valkyria_filter(buffer: &mut crate::filters::FilterBuffer, _hp: &crate::params::HookParam) {
    let bytes = buffer.as_bytes();
    if bytes == b"\\r" || bytes == b"\\R" {
        buffer.assign_bytes(b"\n");
    }
}

impl HookConfig {
    pub fn valkyria() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "VALKYRIA",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(valkyria_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ValkyriaAdapter;

impl ValkyriaAdapter {
    pub const fn name(self) -> &'static str {
        "VALKYRIA"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if crate::engine::check::FileEvidence::parse(GATE_FILE).matches_any(input) {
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
        text_extent_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(text_extent) = text_extent_addr else {
            return DiscoveryResult::NoMatch;
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(text_extent) = find_import_entry(main_ranges, module_base, text_extent) else {
            return DiscoveryResult::NoMatch;
        };
        let seh = BytePattern::must_parse(SEH_START);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(disp) = find_iat_call_or_mov(range, text_extent, None) else {
                continue;
            };

            let Some(addr) = reverse_find_in_range_aligned(&seh, range, disp, 0x400, 0, true)
            else {
                continue;
            };
            candidates.push(HookCandidate {
                address: addr,
                config: HookConfig::valkyria(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/valkyria.rs"]
mod tests;
