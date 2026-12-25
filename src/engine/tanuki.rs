use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_replacer_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const TANUKI_VALUE: &str = "40 81 00 00";

const HOOK1_BACK_RANGE: usize = 0x400;

const HOOK2_SIG: &str = "?? 9F 88 00 00 66";
const HOOK2_BACK_RANGE: usize = 0x1000;

const HOOK3_SIG: &str = "83 FE 0D 0F 84 ?? ?? ?? ?? 57 E8 ?? ?? ?? ?? 83 C4 04 85 C0 0F 85 ?? ?? ?? ?? 33 FF 39 7D ?? 74 ?? 8A 55 ?? B9 00 02 00 00 84 D2 B8 00 23 00 00 0F 44 C1 8B 8D ?? ?? ?? ?? 8A 31 8B C8 81 C9 00 14 00 00 84 F6 0F 45 C8 84 D2 75 ?? 84 F6 74 ?? 8B F9 81 CF 00 30 00 00 E9 ?? ?? ?? ??";
const HOOK3_BACK_RANGE: usize = 0x300;

pub fn tanuki3_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_replacer_bytes(buffer, &[0x98, 0x87], &[0x81, 0x5c, 0x81, 0x5c]);
}

impl HookConfig {
    pub fn tanuki_soft() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TanukiSoft",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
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

    pub fn tanuki() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Tanuki",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    pub fn tanuki3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Tanuki3",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(tanuki3_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TanukiAdapter;

impl TanukiAdapter {
    pub const fn name(self) -> &'static str {
        "Tanuki"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*.tac").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let a = self.discover_1(input);
        if let DiscoveryResult::Found(_) = a {
            return a;
        }
        let b = self.discover_2(input);
        if let DiscoveryResult::Found(_) = b {
            return b;
        }
        self.discover_3(input)
    }

    pub fn discover_1(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(TANUKI_VALUE);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(function) =
                    find_enclosing_aligned_function(range, addr, HOOK1_BACK_RANGE)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: function,
                        config: HookConfig::tanuki_soft(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover_2(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(HOOK2_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(function) =
                    find_enclosing_aligned_function(range, addr, HOOK2_BACK_RANGE)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: function,
                        config: HookConfig::tanuki(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover_3(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pat = BytePattern::must_parse(HOOK3_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(function) =
                    find_enclosing_aligned_function(range, addr, HOOK3_BACK_RANGE)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: function,
                        config: HookConfig::tanuki3(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(TanukiAdapter);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TanukiLastAdapter;

impl TanukiLastAdapter {
    pub const fn name(self) -> &'static str {
        "Tanuki_last"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*.g2").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        TanukiAdapter.discover_1(input)
    }
}

super::impl_engine_adapter!(TanukiLastAdapter);

#[cfg(test)]
#[path = "../../tests/unit/engine/tanuki.rs"]
mod tests;
