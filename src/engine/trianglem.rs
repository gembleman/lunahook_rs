use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{find_enclosing_aligned_function, find_push_imm32_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

const STRING_FIRST_NAME: &[u8] = b"$\0{\0F\0i\0r\0s\0t\0N\0a\0m\0e\0}\0\0\0";

const SIG_M2: &str = "33 FF 66 39 3B 74";

const APP_INFO_PATHS: [&str; 10] = [
    "fsroot_0/common/app_info.rson",
    "fsroot_1/common/app_info.rson",
    "fsroot_2/common/app_info.rson",
    "fsroot_3/common/app_info.rson",
    "fsroot_4/common/app_info.rson",
    "fsroot_5/common/app_info.rson",
    "fsroot_6/common/app_info.rson",
    "fsroot_7/common/app_info.rson",
    "fsroot_8/common/app_info.rson",
    "fsroot_9/common/app_info.rson",
];

fn string_pattern(bytes: &[u8]) -> BytePattern {
    BytePattern::from_bytes_mask(bytes, &vec![u8::MAX; bytes.len()])
        .expect("TriangleM UTF-16 string pattern is non-empty")
}

impl HookConfig {
    pub fn trianglem1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TriangleM",
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF16),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn trianglem2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TriangleM",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ebx),
                SourceEncoding::Utf16,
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TriangleMAdapter;

impl TriangleMAdapter {
    pub const fn name(self) -> &'static str {
        "TriangleM"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if APP_INFO_PATHS
            .iter()
            .any(|path| FileEvidence::parse(path).matches_any(input))
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        use super::config::run_all_strategies;
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        run_all_strategies(vec![
            Box::new(move || strategy_m1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || strategy_m2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn strategy_m1(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let string_pat = string_pattern(STRING_FIRST_NAME);
    for range in input.ranges().iter() {
        for offset in string_pat.scan(&range.bytes) {
            let Some(string_addr) = range.base.checked_add(offset) else {
                continue;
            };

            let Some(push) = find_push_imm32_in_range(
                range,
                string_addr,
                range.base,
                range.base + range.bytes.len(),
            ) else {
                continue;
            };
            let Some(func) = find_enclosing_aligned_function(range, push, 0x800) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: func,
                config: HookConfig::trianglem1(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

fn strategy_m2(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let pat = BytePattern::must_parse(SIG_M2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: addr,
                config: HookConfig::trianglem2(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

super::impl_engine_adapter!(TriangleMAdapter);

#[cfg(test)]
#[path = "../../tests/unit/engine/trianglem.rs"]
mod tests;
