use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    find_enclosing_aligned_function, find_iat_call_or_mov, find_import_entry, main_module_base,
};
use super::{Architecture, DetectionInput, DetectionResult, ExportInput, ScanInput};
use crate::discovery::BytePattern;
use crate::filters::new_line_char_to_space_a;
use crate::params::HookType;

pub const ATELIER_FILE: &str = "message.dat";

pub const ATELIER2_FILES1: &[&str] = &["*.arc", "*.ari"];
pub const ATELIER2_FILES2: &[&str] = &["arc/*.arc", "arc/*.ari"];

pub const ATELIER_SIG2: &str = "51 50 e8 ?? ?? ?? ?? 83 c4 08 85 c0 78 a1";

pub const ATELIER_SIG3: &str =
    "55 8b ec 6a ff 68 80 b9 4d 00 64 a1 ?? ?? ?? ?? 50 51 81 ec ac 00 00 00";

pub const ATELIER_SIG4: &str = "e8 90 a8 ff ff 89 45 f8 8b 4d 10 51 8b 55 0c 52 8b 45 08 50";

pub const ATELIER_SIG5: &str = "c2 04 00 55 8b ec 6a ff 68 ?? ?? ?? ?? 64 a1 00 00 00 00 50 51";

pub const ATELIER_SIGX: &str = "3d f0 41 00 00 75";

pub const ATELIER2_H3_SIG: &str = "a1 ?? ?? ?? ?? 53 8b 5c 24 08 56 8b f1 57 85 db 89 06 74 ?? 8b c3 c1 e8 10 66 85 c0 75 ?? 0f b7 c3 50 e8 ?? ?? ?? ?? eb ?? 53 ff 15 ?? ?? ?? ??";

pub const ATELIER2_SIG2: &str = "83 fe 34 f6 ?? 88 ?? 24 29 7d";

pub fn atelier_filter(buffer: &mut crate::filters::FilterBuffer, _hp: &crate::params::HookParam) {
    new_line_char_to_space_a(buffer);
}

impl HookConfig {
    pub fn atelier1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Atelier KAGUYA",
            hook_type: HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn atelier_kaguya2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Atelier KAGUYA2",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_AFTER_OVERWRITE
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(atelier_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn atelier_kaguya3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Atelier KAGUYA3",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(atelier_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn atelier_kaguyax() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Atelier KAGUYA3",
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

    pub fn atelier2_h3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Atelier2_1",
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

    pub fn atelier2_char() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Atelier KAGUYA3",
            hook_type: HookType::USING_CHAR | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(10))),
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

    pub fn atelier2_iat(indirect: bool) -> Self {
        let hook_type = if indirect {
            HookType::USING_STRING | HookType::DATA_INDIRECT
        } else {
            HookType::USING_STRING
        };
        let indirection = if indirect {
            Indirection::Indirect { index: 0 }
        } else {
            Indirection::Direct
        };
        Self {
            architecture: Architecture::X86,
            name: "Atelier KAGUYA2",
            hook_type,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: indirection,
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
pub struct AtelierAdapter;

impl AtelierAdapter {
    pub const fn name(self) -> &'static str {
        "Atelier"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::File(ATELIER_FILE), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        for range in input.ranges() {
            let bytes = &range.bytes;
            let len = bytes.len();
            for i in 0..len.saturating_sub(4) {
                if bytes[i] == 0x83 && bytes[i + 1] == 0xc6 && bytes[i + 2] == 0x40 {
                    let j_start = i.saturating_sub(0x200);
                    let mut curr = i;
                    while curr >= j_start + 4 {
                        if bytes[curr - 4] == 0xcc
                            && bytes[curr - 3] == 0xcc
                            && bytes[curr - 2] == 0x6a
                            && bytes[curr - 1] == 0xff
                        {
                            return DiscoveryResult::Found(vec![HookCandidate {
                                address: range.base + curr - 2,
                                config: HookConfig::atelier1(),
                            }]);
                        }
                        curr -= 1;
                    }
                    break;
                }
            }
        }

        let pat2 = BytePattern::must_parse(ATELIER_SIG2);
        for range in input.ranges() {
            if let Some(off) = pat2.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off,
                    config: HookConfig::atelier_kaguya2(),
                }]);
            }
        }

        let patx = BytePattern::must_parse(ATELIER_SIGX);
        for range in input.ranges() {
            if let Some(off) = patx.find(&range.bytes) {
                let match_addr = range.base + off;
                if let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, 0x1000)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: func_addr,
                        config: HookConfig::atelier_kaguyax(),
                    }]);
                }
            }
        }

        let pat3 = BytePattern::must_parse(ATELIER_SIG3);
        for range in input.ranges() {
            if let Some(off) = pat3.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off,
                    config: HookConfig::atelier_kaguya3(),
                }]);
            }
        }

        let pat4 = BytePattern::must_parse(ATELIER_SIG4);
        for range in input.ranges() {
            if let Some(off) = pat4.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off + 12,
                    config: HookConfig::atelier_kaguya3(),
                }]);
            }
        }

        let pat5 = BytePattern::must_parse(ATELIER_SIG5);
        for range in input.ranges() {
            if let Some(off) = pat5.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off + 3,
                    config: HookConfig::atelier_kaguya3(),
                }]);
            }
        }

        DiscoveryResult::NoMatch
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Atelier2Adapter;

impl Atelier2Adapter {
    pub const fn name(self) -> &'static str {
        "Atelier2"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let m1 = check(&CheckBy::FileAll(ATELIER2_FILES1), input);
        let m2 = check(&CheckBy::FileAll(ATELIER2_FILES2), input);
        if m1 || m2 {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let pat_h3 = BytePattern::must_parse(ATELIER2_H3_SIG);
        for range in input.ranges() {
            if let Some(off) = pat_h3.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off,
                    config: HookConfig::atelier2_h3(),
                }]);
            }
        }

        let pat_sig2 = BytePattern::must_parse(ATELIER2_SIG2);
        for range in input.ranges() {
            if let Some(off) = pat_sig2.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off + 9,
                    config: HookConfig::atelier2_char(),
                }]);
            }
        }

        DiscoveryResult::NoMatch
    }

    pub fn discover_with_iat(
        self,
        input: &dyn ScanInput,
        export: &dyn ExportInput,
    ) -> DiscoveryResult {
        let disc = self.discover(input);
        if !disc.candidates().is_empty() {
            return disc;
        }

        let iat_target = export
            .exports()
            .iter()
            .find(|e| e.symbol == "TextOutA" && e.module.eq_ignore_ascii_case("gdi32.dll"))
            .map(|e| e.address);

        let iat_target_slot = iat_target.and_then(|target| {
            let main_ranges = input.readable_main_ranges();
            let module_base = main_module_base(main_ranges)?;
            find_import_entry(main_ranges, module_base, target)
        });

        if let Some(target) = iat_target_slot {
            for range in input.ranges() {
                if let Some(call_addr) = find_iat_call_or_mov(range, target, None)
                    && let Some(func_addr) =
                        find_enclosing_aligned_function(range, call_addr, 0x1000)
                {
                    let indirect = call_addr.saturating_sub(func_addr) > 0x40;
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: func_addr,
                        config: HookConfig::atelier2_iat(indirect),
                    }]);
                }
            }
        }

        DiscoveryResult::NoMatch
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/atelier.rs"]
mod tests;
