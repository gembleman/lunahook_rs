use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};
use std::sync::atomic::{AtomicUsize, Ordering};

pub const ARCHIVE_EXTENSIONS: &[&str] = &["*.dsk", "*.pal", "*.pft", "*.fnt"];

pub const RESOURCE_MARKER: &str = "AbogadoPowers / Scarecrow";

pub const SIGNATURE: &str =
    "a1 ?? ?? ?? ?? 33 c9 8a 08 85 c9 0f 84 ?? ?? ?? ?? e8 ?? ?? ?? ?? 85 c0";

pub static TEXT_GLOBAL: AtomicUsize = AtomicUsize::new(0);

pub fn abogadopowers_text_fun(
    _context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let global = TEXT_GLOBAL.load(Ordering::Relaxed);
    if global == 0 {
        return;
    }

    let Ok(ptr_range) = crate::discovery::readable_range(global, 4) else {
        return;
    };
    let Ok(ptr_bytes) = ptr_range.read() else {
        return;
    };
    let text_ptr =
        usize::from_ne_bytes(ptr_bytes.as_slice().try_into().expect("pointer-width read"));
    if text_ptr == 0 {
        return;
    }
    let Ok(text_range) = crate::discovery::readable_range(text_ptr, 2) else {
        return;
    };
    let Ok(text_bytes) = text_range.read() else {
        return;
    };
    buffer.assign_bytes(&text_bytes);
}

pub fn abogadopowers_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let bytes = buffer.as_bytes();
    if bytes.first().is_none_or(|&b| b == b'_') {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn abogadopowers() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AbogadoPowers",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: TextReadMode::NullTerminated {
                        max_units: 16 * 1024,
                    },
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(abogadopowers_filter),
            text_fun: Some(abogadopowers_text_fun),
            line_separator: &[],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AbogadoPowersAdapter;

impl AbogadoPowersAdapter {
    pub const fn name(self) -> &'static str {
        "AbogadoPowers"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check(&CheckBy::FileAll(ARCHIVE_EXTENSIONS), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pattern = BytePattern::parse(SIGNATURE).expect("AbogadoPowers signature is valid");
        let mut candidates = Vec::new();
        for range in input.ranges() {
            scan_range(range, &pattern, &mut candidates);
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

fn scan_range(range: &ScanRange, pattern: &BytePattern, candidates: &mut Vec<HookCandidate>) {
    for offset in pattern.scan(&range.bytes) {
        let Some(window) = range.bytes.get(offset + 1..offset + 5) else {
            continue;
        };
        TEXT_GLOBAL.store(
            u32::from_le_bytes(window.try_into().expect("4 bytes")) as usize,
            Ordering::Relaxed,
        );
        candidates.push(HookCandidate {
            address: range.base + offset,
            config: HookConfig::abogadopowers(),
        });
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

super::impl_engine_adapter!(AbogadoPowersAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/abogadopowers.rs"]
mod tests;
