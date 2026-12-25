use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_funcstart};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::{acastw, re_sub_utf16, str_replace_utf16, str_split_bytes, wcasta};
use std::sync::Mutex;

pub const FRONTWING_SIGNATURE: &str = "05 00 00 00 80 15 00 00 00 80 d1 f8 85 c0";

pub const FRONTWING2_FILES: &[&str] = &[
    "MDT/*.dat",
    "BGM.dat",
    "CHIP.dat",
    "ef.dat",
    "Init.dat",
    "SE.dat",
];

pub const FRONTWING2_SIG1: &str = "68 b4 00 00 00 6a 00 8b 55 08 81 c2 ?? ?? ?? ?? 52 e8 ?? ?? ?? ?? 83 c4 0c 68 b3 00 00 00 8b 45 08 8b 88 ?? ?? ?? ?? 03 4d fc 51 8b 55 08 81 c2 ?? ?? ?? ?? 52 e8 ?? ?? ?? ??";

pub const FRONTWING2_SIG2: &str = "8b 55 f8 03 55 10 03 55 ?? 8b 45 0c 0f be 0c 10 83 f9 0d 75 ?? 8b 55 f8 03 55 10 03 55 ?? 8b 45 0c 0f be 4c 10 01 83 f9 0a 75 ?? 8b 55 f8 03 55 10 03 55 ?? 8b 45 0c 0f be 4c 10 02 83 f9 0d 75 ?? 8b 55 f8 03 55 10 03 55 ?? 8b 45 0c 0f be 4c 10 03 83 f9 0a 74 ??";

pub fn frontwing2_filter1(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let raw = buffer.as_bytes();
    let lines = str_split_bytes(raw, b"\n");
    let mut combined = Vec::new();
    for line in lines {
        if line.len() > 1 {
            combined.extend_from_slice(&line);
        } else {
            break;
        }
    }
    let mut ws = acastw(&combined);
    ws = str_replace_utf16(&ws, &['\r' as u16], &[]);
    ws = re_sub_utf16(&ws, r"[\w\d]*\\[\w\d]*\\[\w\d_]*", "");
    ws = re_sub_utf16(&ws, r"\[rb,(.*?),(.*?)\]", "$1");
    ws = re_sub_utf16(&ws, r",(.*?),(.*?)", "$1$2");

    let out = wcasta(&ws);
    buffer.assign_bytes(&out);
}

pub fn frontwing2_filter2(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let mut guard = LAST.lock().unwrap();
    let current = buffer.as_bytes();
    if *guard == current {
        buffer.clear();
    } else {
        *guard = current.to_vec();
    }
}

impl HookConfig {
    pub fn frontwing() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "FrontWing",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn frontwing2_strat1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "FrontWing",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(frontwing2_filter1),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn frontwing2_strat2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "FrontWing",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(frontwing2_filter2),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FrontWingAdapter;

impl FrontWingAdapter {
    pub const fn name(self) -> &'static str {
        "FrontWing"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        DetectionResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pattern = BytePattern::must_parse(FRONTWING_SIGNATURE);
        for range in input.ranges() {
            let Some(offset) = pattern.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(faddr) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                .or_else(|| find_funcstart(range, addr, 0x240))
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: faddr,
                config: HookConfig::frontwing(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(FrontWingAdapter, certain);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FrontWing2Adapter;

impl FrontWing2Adapter {
    pub const fn name(self) -> &'static str {
        "FrontWing2"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(FRONTWING2_FILES)
    }

    fn discover_strat1(input: &dyn ScanInput) -> DiscoveryResult {
        let pattern = BytePattern::must_parse(FRONTWING2_SIG1);
        for range in input.ranges() {
            let Some(off) = pattern.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(off + 53) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config: HookConfig::frontwing2_strat1(),
            }]);
        }
        DiscoveryResult::NoMatch
    }

    fn discover_strat2(input: &dyn ScanInput) -> DiscoveryResult {
        let pattern = BytePattern::must_parse(FRONTWING2_SIG2);
        for range in input.ranges() {
            let Some(off) = pattern.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(off) else {
                continue;
            };
            let Some(faddr) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: faddr,
                config: HookConfig::frontwing2_strat2(),
            }]);
        }
        DiscoveryResult::NoMatch
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let strat1 = Self::discover_strat1(input);
        if matches!(strat1, DiscoveryResult::Found(_)) {
            return strat1;
        }
        Self::discover_strat2(input)
    }
}

super::impl_engine_adapter!(FrontWing2Adapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/frontwing.rs"]
mod tests;
