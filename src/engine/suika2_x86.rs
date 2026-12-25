use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{main_module_base, reverse_find_in_range};
use super::{Architecture, DetectionResult, DiscoveryResult, ScanInput, process_basename};
use crate::discovery::BytePattern;
use crate::params::HookType;

pub const EXPORT_MODULE: &str = "msvcrt.dll";

pub const EXPORT_SYMBOL: &str = "_strdup";

const PROCESS: &str = "suika.exe";

const COPYRIGHT: &[u8] = b"Suika2: Copyright";

const COPYRIGHT_SPAN: usize = 0x200000;

const FORMAT: &[u8] = b"\\#{%06x}%s\\#{%06x}%s\0";

const PROLOGUE: &str = "55 57 56";

const BACK_RANGE: usize = 0x200;

const fn config(name: &'static str, hook_type: HookType, slot: usize) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name,
        hook_type,
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot))),
            SourceEncoding::Utf8,
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn find_bytes(input: &dyn ScanInput, needle: &[u8]) -> Option<usize> {
    let pattern = BytePattern::from_bytes_mask(needle, &vec![u8::MAX; needle.len()]).ok()?;
    input
        .readable_main_ranges()
        .iter()
        .find_map(|range| range.base.checked_add(pattern.find(&range.bytes)?))
}

fn find_format_function(input: &dyn ScanInput) -> Option<usize> {
    let string = u32::try_from(find_bytes(input, FORMAT)?).ok()?;
    let reference = find_bytes(input, &string.to_le_bytes())?;
    let prologue = BytePattern::must_parse(PROLOGUE);
    input
        .readable_main_ranges()
        .iter()
        .find_map(|range| reverse_find_in_range(&prologue, range, reference, BACK_RANGE))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Suika2X86Adapter;

impl Suika2X86Adapter {
    pub const fn name(self) -> &'static str {
        "Suika2_msvcrt"
    }

    pub fn detect(self, input: &dyn ScanInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let named = input
            .process_name()
            .is_some_and(|name| process_basename(name).eq_ignore_ascii_case(PROCESS));
        if named || has_copyright(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(
        self,
        input: &dyn ScanInput,
        strdup: Option<usize>,
    ) -> DiscoveryResult<HookCandidate> {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let base_type = HookType::USING_STRING.union(HookType::CODEC_UTF8);
        let mut candidates = Vec::new();
        if let Some(address) = strdup {
            candidates.push(HookCandidate {
                address,
                config: config("Suika2_msvcrt", base_type, 1),
            });
        }
        if let Some(address) = find_format_function(input) {
            candidates.push(HookCandidate {
                address,
                config: config("Suika2_06x", base_type.union(HookType::NO_CONTEXT), 2),
            });
        }
        if candidates.is_empty() {
            DiscoveryResult::NoMatch
        } else {
            DiscoveryResult::Found(candidates)
        }
    }
}

fn has_copyright(input: &dyn ScanInput) -> bool {
    let ranges = input.readable_main_ranges();
    let Some(base) = main_module_base(ranges) else {
        return false;
    };
    let end = base.saturating_add(COPYRIGHT_SPAN);
    ranges.iter().any(|range| {
        let length = end.saturating_sub(range.base).min(range.bytes.len());
        range.bytes[..length]
            .windows(COPYRIGHT.len())
            .any(|window| window == COPYRIGHT)
    })
}

#[cfg(test)]
#[path = "../../tests/unit/engine/suika2_x86.rs"]
mod tests;
