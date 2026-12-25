use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::find_enclosing_aligned_function;
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{
    FilterBuffer, char_replacer_bytes, string_filter_between_bytes, string_filter_bytes,
};
use crate::params::{HookParam, HookType};

pub const NITROPLUS_SIG1: &str = "b0 74 53";

pub const NITROPLUS_MBSINC_SIG: &str = "8b 0b 51 e8 ?? ?? ?? ?? 83 c4 04 89 03 80 38 00 75 ?? 80 bc ?? ?? ?? ?? ?? ?? 74 ?? 8b 44 24 ?? 33 f6 3b c6 74 ?? 68 00 02 00 00 8d 94 24 ?? ?? ?? ?? 56 52 89 03 e8 ?? ?? ?? ??";

pub const NITROPLUS_SIG2: &str =
    "8d b4 29 ?? ?? ?? ?? 74 20 8d bc bd ?? ?? ?? ?? 8b 56 b0 e8 ?? ?? ?? ??";

pub const TOTONO_SIG1: &str = "81 f9 21 00 21 00 74 ?? 81 f9 3f 00 21 00 74 ?? 81 f9 21 00 3f 00 74 ?? 81 f9 3f 00 3f 00 74 ??";

pub const TOTONO_SIG2: &str = "c7 44 24 04 24 53 59 53 c7 44 24 08 54 45 4d 5f c7 44 24 0c 6c 61 73 74 c7 44 24 10 5f 74 65 78";

pub const NITROPLUSPLUS_SIG: &str = "0f 84 ?? ?? ?? ?? eb 04 8b 44 24 20 8b 4c 24 24";

pub fn totono_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let a1 = context.ecx as u32;
    #[cfg(target_arch = "x86_64")]
    let a1 = context.rcx as u32;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let a1 = 0u32;

    if a1 == 0 {
        return;
    }

    if (a1 & 0xFF00) != 0 {
        let v4 = [((a1 >> 8) & 0xFF) as u8, (a1 & 0xFF) as u8];
        buffer.assign_bytes(&v4);
    } else if a1 == 2162721 || a1 == 2162751 || a1 == 4128801 || a1 == 4128831 {
        let v4 = [((a1 >> 16) & 0xFF) as u8, (a1 & 0xFF) as u8];
        buffer.assign_bytes(&v4);
    } else {
        let v4 = [(a1 & 0xFF) as u8];
        buffer.assign_bytes(&v4);
    }
}

pub fn nitroplus_sys_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.len() <= 2 {
        buffer.clear();
        return;
    }

    string_filter_bytes(buffer, b"\x81@");
    char_replacer_bytes(buffer, b'\r', b' ');
    string_filter_between_bytes(buffer, b"<", b">");

    let s = buffer.as_bytes();
    let trimmed_start = s
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(s.len());

    buffer.retain_range(trimmed_start..s.len());
}

impl HookConfig {
    pub fn nitroplus1(offset: i32) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Nitroplus",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::BaseOffset(offset),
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

    pub fn nitroplus_mbsinc() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Nitroplus",
            hook_type: HookType::USING_CHAR | HookType::DATA_INDIRECT | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::length(1),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn nitroplus2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Nitroplus2",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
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

    pub fn nitroplus_totono() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Nitroplus3",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(totono_text_fun),
            line_separator: &[],
        }
    }

    pub fn nitroplusplus() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "NitroplusSystem",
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
            filter: Some(nitroplus_sys_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NitroplusAdapter;

impl NitroplusAdapter {
    pub const fn name(self) -> &'static str {
        "Nitroplus"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::File("*.npa"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let sig1 = BytePattern::must_parse(NITROPLUS_SIG1);
        let mbsinc_pat = BytePattern::must_parse(NITROPLUS_MBSINC_SIG);
        for range in input.ranges() {
            if let Some(off) = sig1.find(&range.bytes)
                && off + 3 < range.bytes.len()
            {
                let b = range.bytes[off + 3] & 3;
                let offset = -0x14 + ((b as i32) << 2);

                let mut curr = off;
                while curr >= 2 {
                    if range.bytes[curr] == 0x83 && range.bytes[curr + 1] == 0xec {
                        break;
                    }
                    curr -= 1;
                }

                if curr >= 2
                    && let Some(hook_addr) = range.base.checked_add(curr)
                {
                    let mut candidates = vec![HookCandidate {
                        address: hook_addr,
                        config: HookConfig::nitroplus1(offset),
                    }];

                    for mbsinc_range in input.ranges() {
                        if let Some(m_off) = mbsinc_pat.find(&mbsinc_range.bytes)
                            && let Some(m_addr) = mbsinc_range.base.checked_add(m_off + 2)
                        {
                            candidates.push(HookCandidate {
                                address: m_addr,
                                config: HookConfig::nitroplus_mbsinc(),
                            });
                            break;
                        }
                    }

                    return DiscoveryResult::Found(candidates);
                }
            }
        }

        let sig2 = BytePattern::must_parse(NITROPLUS_SIG2);
        for range in input.ranges() {
            if let Some(off) = sig2.find(&range.bytes)
                && let Some(hook_addr) = range.base.checked_add(off + 14)
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: hook_addr,
                    config: HookConfig::nitroplus2(),
                }]);
            }
        }

        let tot1 = BytePattern::must_parse(TOTONO_SIG1);
        let tot2 = BytePattern::must_parse(TOTONO_SIG2);
        for range in input.ranges() {
            let found_off = tot1.find(&range.bytes).or_else(|| tot2.find(&range.bytes));
            if let Some(off) = found_off
                && let Some(matched_addr) = range.base.checked_add(off)
                && let Some(faddr) = find_enclosing_aligned_function(range, matched_addr, 0x100)
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: faddr,
                    config: HookConfig::nitroplus_totono(),
                }]);
            }
        }

        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(NitroplusAdapter, certain);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NitroplusplusAdapter;

impl NitroplusplusAdapter {
    pub const fn name(self) -> &'static str {
        "Nitroplusplus"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::File("system.dll"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let pat = BytePattern::must_parse(NITROPLUSPLUS_SIG);
        for range in input.ranges() {
            if let Some(off) = pat.find(&range.bytes)
                && let Some(addr) = range.base.checked_add(off)
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::nitroplusplus(),
                }]);
            }
        }

        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(NitroplusplusAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/nitroplus.rs"]
mod tests;
