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

const SIG_1: &str = "64 a3 00 00 00 00 8b f1 8b 45 08 0f 57 c0 c7 06 02 00 00 00";

const SIG_2: &str = "b8 ff 00 00 00 66 3b 06 1b c0 f7 d8 40";

const SIG_3: &str = "6a ff 6a 00 56";

fn utf16_spec(source: ExtractionSource, index: Option<i32>) -> ExtractionSpec {
    ExtractionSpec::new(
        source,
        SourceEncoding::Utf16,
        match index {
            Some(index) => Indirection::Indirect { index },
            None => Indirection::Direct,
        },
    )
}

impl HookConfig {
    pub fn bkengine1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "BKEngine1",
            hook_type: HookType::CODEC_UTF16 | HookType::DATA_INDIRECT,
            extraction: utf16_spec(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                Some(0),
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn bkengine2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "BKEngine2",
            hook_type: HookType::CODEC_UTF16 | HookType::DATA_INDIRECT | HookType::NO_CONTEXT,
            extraction: utf16_spec(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                Some(0),
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn bkengine3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "BKEngine3",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_STRING,
            extraction: utf16_spec(ExtractionSource::Register(Register::Edx), None),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BkEngineAdapter;

impl BkEngineAdapter {
    pub const fn name(self) -> &'static str {
        "BKEngine"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if super::check::check_file_any(input, &[super::check::FileEvidence::parse("*.bkarc")]) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        super::config::run_all_strategies(vec![
            Box::new(|| bkengine1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| bkengine2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| bkengine3(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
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

fn bkengine1(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_1) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = find_enclosing_aligned_function(range, addr, super::scan::MAX_FUNCTION_SIZE)
    else {
        return DiscoveryResult::NoMatch;
    };
    found(func, HookConfig::bkengine1())
}

fn bkengine2(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_2) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = find_enclosing_aligned_function(range, addr, super::scan::MAX_FUNCTION_SIZE)
    else {
        return DiscoveryResult::NoMatch;
    };
    found(func, HookConfig::bkengine2())
}

fn bkengine3(input: &dyn ScanInput) -> DiscoveryResult {
    use std::collections::HashMap;
    let pat = BytePattern::must_parse(SIG_3);
    let mut counts: HashMap<usize, usize> = HashMap::new();
    for range in input.ranges().iter().filter(|r| r.executable) {
        let mut cur = 0;
        while cur < range.bytes.len() {
            let Some(offset) = pat.find(&range.bytes[cur..]) else {
                break;
            };
            let match_addr = range.base + cur + offset;
            if let Some(func) =
                find_enclosing_aligned_function(range, match_addr, super::scan::MAX_FUNCTION_SIZE)
            {
                *counts.entry(func).or_insert(0) += 1;
            }
            cur += offset + 1;
        }
    }
    let ranked = counts.iter().max_by_key(|(_, count)| *count);
    let Some((&func, _)) = ranked else {
        return DiscoveryResult::NoMatch;
    };

    found(func, HookConfig::bkengine3())
}

super::impl_engine_adapter!(BkEngineAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/bkengine.rs"]
mod tests;
