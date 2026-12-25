use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const SIG_H1: &str = "66 83 f9 41 72 06 66 83 f9 5a 76 0c 66 83 f9 61 72 12 66 83 f9 7a 77 0c";

const SIG_H2: &str = "55 8b ec 83 ec 0c 8b c8 0f b7 00 57 8b 7d 0c 89 55 fc 66 85 c0 74 ?? eb 07 8d a4 24 00 00 00 00 83 c1 02 89 4d f4 66 83 f8 0d";

const UTF16_READ: TextReadOptions = TextReadOptions::null_terminated(16 * 1024);

fn utf16_spec(source: ExtractionSource) -> ExtractionSpec {
    ExtractionSpec {
        source,
        encoding: SourceEncoding::Utf16,
        read: UTF16_READ,
        indirect: Indirection::Direct,
        length_offset: None,
        padding: 0,
    }
}

impl HookConfig {
    pub fn entisgls_h1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EntisGLS",
            hook_type: HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW,
            extraction: utf16_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn entisgls_h2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EntisGLS",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: utf16_spec(ExtractionSource::Register(Register::Eax)),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EntisGlsAdapter;

impl EntisGlsAdapter {
    pub const fn name(self) -> &'static str {
        "EntisGLS"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if super::check::check_file_any(input, &[super::check::FileEvidence::parse("Data\\*.dat")])
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        super::config::first_success(vec![
            Box::new(|| h1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| h2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn first_match<'a>(input: &'a dyn ScanInput, sig: &'a str) -> Option<(usize, &'a ScanRange)> {
    let pat = BytePattern::must_parse(sig);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return Some((range.base + offset, range));
        }
    }
    None
}

fn found(address: usize, config: HookConfig) -> DiscoveryResult {
    DiscoveryResult::Found(vec![HookCandidate { address, config }])
}

fn h1(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_H1) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = find_enclosing_aligned_function(range, addr, super::scan::MAX_FUNCTION_SIZE)
    else {
        return DiscoveryResult::NoMatch;
    };
    found(func, HookConfig::entisgls_h1())
}

fn h2(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match(input, SIG_H2) else {
        return DiscoveryResult::NoMatch;
    };
    found(addr, HookConfig::entisgls_h2())
}

super::impl_engine_adapter!(EntisGlsAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/entisgls.rs"]
mod tests;
