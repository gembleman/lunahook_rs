use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::discovery::BytePattern;
use crate::params::HookType;

pub const ARTEMIS_PFS: &str = "*.pfs";
pub const ARTEMIS_FILES: &[&str] = &[
    "scenario/asbmacro.asb",
    "scenario/main.iet",
    "scenario/main/*.asb",
    "system/*.asb",
    "system/*.iet",
];

pub const ARTEMIS1_SIG: &str = "83 c4 0c 0f b6 c0 85 c0 75 0e";

pub const ARTEMIS2_SIG: &str = "55 8b ec 83 e4 f8 6a ff 68 ?? ?? ?? ?? 64 a1 00 00 00 00 50 83 ec ?? a1 ?? ?? ?? ?? 33 c4 89 44 24 ?? 53 56 57 a1 ?? ?? ?? ?? 33 c4 50 8d 44 24 ?? 64 a3 00 00 00 00 8b f1 8b 5d 08 8b 4d 0c";

pub const ARTEMIS3_SIG: &str = "55 8b ec 83 e4 f8 83 ec 3c a1 ?? ?? ?? ?? 33 c4 89 44 24 38 53 56 8b c1 c7 44 24 14 00 00 00 00 8b 4d 0c 33 f6 57 8b 7d 08 89 44 24 14 89 4c 24 28 80 3f 00 0f 84 ?? ?? ?? ?? 83 b8 ?? ?? ?? ?? 00 8b df";

pub const ARTEMIS_TEXT_SIG: &str = "0f b6 45 08 83 f0 20 2d a1 00 00 00 83 f8 3c 73 ?? ?? ?? ??";

pub const ARTEMIS_CHARX_SIG: &str = "0f b6 c0 83 f0 20 2d a1 00 00 00 83 f8 3c 73 ?? bf 01 00 00 00 eb ?? 83 ?? ?? ?? ?? ?? 01 75 ?? 3c a1 72 04 3c f4 76 04 3c 8e 75 ??";

impl HookConfig {
    pub fn artemis1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Artemis1",
            hook_type: HookType::NO_CONTEXT | HookType::DATA_INDIRECT | HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn artemis2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Artemis2",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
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

    pub fn artemis3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Artemis3",
            hook_type: HookType::USING_STRING | HookType::EMBED_ABLE | HookType::EMBED_AFTER_NEW,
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

    pub fn artemis_text() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ArtemisText",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf8,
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

    pub fn artemis_charx() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "artemis::CTextLayer::COneLine::COneBlock",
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
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Artemis32Adapter;

impl Artemis32Adapter {
    pub const fn name(self) -> &'static str {
        "Artemis"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::File(ARTEMIS_PFS), input)
            || check(&CheckBy::FileAll(ARTEMIS_FILES), input)
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let pat1 = BytePattern::must_parse(ARTEMIS1_SIG);
        for range in input.ranges() {
            if let Some(off) = pat1.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off,
                    config: HookConfig::artemis1(),
                }]);
            }
        }

        let pat2 = BytePattern::must_parse(ARTEMIS2_SIG);
        for range in input.ranges() {
            if let Some(off) = pat2.find(&range.bytes)
                && range.bytes[off] == 0x55
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off,
                    config: HookConfig::artemis2(),
                }]);
            }
        }

        let pat3 = BytePattern::must_parse(ARTEMIS3_SIG);
        for range in input.ranges() {
            if let Some(off) = pat3.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off,
                    config: HookConfig::artemis3(),
                }]);
            }
        }

        let pat_text = BytePattern::must_parse(ARTEMIS_TEXT_SIG);
        for range in input.ranges() {
            if let Some(off) = pat_text.find(&range.bytes) {
                let match_addr = range.base + off;
                if let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, 0x1000)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: func_addr,
                        config: HookConfig::artemis_text(),
                    }]);
                }
            }
        }

        let pat_charx = BytePattern::must_parse(ARTEMIS_CHARX_SIG);
        for range in input.ranges() {
            if let Some(off) = pat_charx.find(&range.bytes) {
                let match_addr = range.base + off;
                if let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, 0x200) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: func_addr,
                        config: HookConfig::artemis_charx(),
                    }]);
                }
            }
        }

        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(Artemis32Adapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/artemis_x86.rs"]
mod tests;
