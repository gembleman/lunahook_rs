use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_import_entry, main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, char_filter_bytes, string_filter_between_bytes};
use crate::params::{HookParam, HookType};
use crate::protocol::TEXT_BUFFER_SIZE;
use crate::stringutils::re_sub_bytes;
use crate::text::TextReadOptions;

const SIG_YUKA_SYSTEM2: &str = "55 8b ec 8b 45 08 8b 4d 0c 8a 11 88 10 5d c3";

const SIG_YUKA_SYSTEM2_HOOK2: &str = "0f b6 07 83 e8 40 75 ?? 0f b6 47 01 83 e8 67 8d 4f 01 75 ?? 0f b6 41 01 83 c1 01 83 e8 66 74 ??";

const SIG_YUKA_SYSTEM1: &str = "80 3d ?? ?? ?? ?? 01 75 11 b9 ?? ?? ?? ?? c6 05 ?? ?? ?? ?? 00";

fn h1_pattern(slot: usize) -> BytePattern {
    let slot_bytes = (slot as u32).to_le_bytes();
    const H1_PATTERN_LEN: usize = 66;
    enum Seg<'a> {
        Exact(&'a [u8]),
        Wild(usize),
    }
    let segments: [Seg; 13] = [
        Seg::Exact(&[0xff, 0x15]),
        Seg::Exact(&slot_bytes),
        Seg::Exact(&[0x83, 0xf8, 0x01, 0x0f, 0x85]),
        Seg::Wild(4),
        Seg::Exact(&[0x33, 0xd2, 0xb9, 0x02, 0x00, 0x00, 0x00, 0xbf]),
        Seg::Wild(4),
        Seg::Exact(&[0x8b, 0xf3, 0x33, 0xc0, 0xf3, 0xa6, 0x74]),
        Seg::Wild(1),
        Seg::Exact(&[0xb8]),
        Seg::Wild(4),
        Seg::Exact(&[
            0x8a, 0x48, 0x02, 0x83, 0xc0, 0x02, 0x83, 0xc2, 0x02, 0x84, 0xc9, 0x74,
        ]),
        Seg::Wild(1),
        Seg::Exact(&[
            0xb9, 0x02, 0x00, 0x00, 0x00, 0x8b, 0xf8, 0x8b, 0xf3, 0x33, 0xed, 0xf3, 0xa6,
        ]),
    ];

    let mut bytes = Vec::with_capacity(H1_PATTERN_LEN);
    let mut mask = Vec::with_capacity(H1_PATTERN_LEN);
    for seg in segments {
        match seg {
            Seg::Exact(b) => {
                bytes.extend_from_slice(b);
                mask.extend(vec![u8::MAX; b.len()]);
            }
            Seg::Wild(n) => {
                bytes.extend(vec![0u8; n]);
                mask.extend(vec![0u8; n]);
            }
        }
    }
    BytePattern::from_bytes_mask(&bytes, &mask).expect("YukaSystem2 h1 signature must build")
}

impl HookConfig {
    pub fn yuka_system2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "YukaSystem2",
            hook_type: HookType::USING_SPLIT | HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(super::config::SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                indirect: None,
            }),
            filter: Some(yuka_system2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn yuka_system2_hook2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "YukaSystem2",
            hook_type: HookType::USING_SPLIT | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions {
                    mode: crate::text::TextReadMode::SingleChar,
                    invalid: crate::text::InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: Some(super::config::SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn yuka_system2_h1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "caramelbox",
            hook_type: HookType::USING_CHAR | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: crate::text::TextReadMode::SingleChar,
                    invalid: crate::text::InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(yuka_system2_h1_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn yuka_system1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "YukaSystem1",
            hook_type: HookType::USING_STRING | HookType::KNOWN_UNSTABLE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(yuka_system1_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn yuka_system2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes();

    if s.iter().all(|b| b.is_ascii()) {
        buffer.clear();
        return;
    }

    let str_content = re_sub_bytes(s, r"@r\((.*?),(.*?)\)", "$1");

    let Ok(text) = std::str::from_utf8(&str_content) else {
        buffer.assign_bytes(&str_content);
        return;
    };
    let chars: Vec<char> = text.chars().collect();
    if chars.len() == 1 {
        buffer.clear();
        return;
    }
    for c in &chars {
        let u = *c as u32;
        if ('A' as u32..='z' as u32).contains(&u)
            || ('0' as u32..='9' as u32).contains(&u)
            || matches!(u, 0x22 | 0x2e | 0x2d | 0x23 | 65533 | 0x02)
        {
            buffer.clear();
            return;
        }
    }
    buffer.assign_bytes(&str_content);
}

pub fn yuka_system2_h1_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_filter_bytes(buffer, b'@');
}

pub fn yuka_system1_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let mut bytes = buffer.as_bytes().to_vec();
    if bytes.len() >= 2 && bytes[bytes.len() - 2] > 0 && bytes.len() < TEXT_BUFFER_SIZE {
        bytes.push(b' ');
        buffer.assign_vec(bytes);
    }
    string_filter_between_bytes(buffer, b"@r(", b")");
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

pub fn insert_yuka_system2(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_YUKA_SYSTEM2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::yuka_system2(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

pub fn insert_yuka_system2_hook2(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_YUKA_SYSTEM2_HOOK2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(address) =
            find_enclosing_aligned_function(range, range.base + offset, MAX_FUNCTION_SIZE)
        else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::yuka_system2_hook2(),
        }]);
    }
    DiscoveryResult::NoMatch
}

const H1_FUNCTION_SEARCH: usize = 0x100;

pub fn insert_yuka_system2_h1(
    input: &dyn ScanInput,
    is_dbcs_lead_ex: Option<usize>,
) -> DiscoveryResult {
    let Some(is_dbcs_lead_ex) = is_dbcs_lead_ex else {
        return DiscoveryResult::NoMatch;
    };
    let main_ranges = input.readable_main_ranges();
    let Some(module_base) = main_module_base(main_ranges) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(slot) = find_import_entry(main_ranges, module_base, is_dbcs_lead_ex) else {
        return DiscoveryResult::NoMatch;
    };
    let pattern = h1_pattern(slot);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pattern.find(&range.bytes) else {
            continue;
        };
        let Some(match_addr) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(address) = find_enclosing_aligned_function(range, match_addr, H1_FUNCTION_SEARCH)
        else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::yuka_system2_h1(),
        }]);
    }
    DiscoveryResult::NoMatch
}

pub fn insert_yuka_system1(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_YUKA_SYSTEM1);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(address) = range.base.checked_add(offset) else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::yuka_system1(),
        }]);
    }
    DiscoveryResult::NoMatch
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct YukaSystem2Adapter;

impl YukaSystem2Adapter {
    pub const fn name(self) -> &'static str {
        "YukaSystem2"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::File("*.ykc"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_export(input, None)
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        is_dbcs_lead_ex: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        super::config::run_all_strategies(vec![
            Box::new(move || {
                super::config::first_success(vec![
                    Box::new(move || insert_yuka_system2_h1(input, is_dbcs_lead_ex))
                        as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| insert_yuka_system1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                ])
            }) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || {
                super::config::first_success(vec![
                    Box::new(|| insert_yuka_system2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| insert_yuka_system2_hook2(input))
                        as Box<dyn FnOnce() -> DiscoveryResult>,
                ])
            }) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/yuka_system2.rs"]
mod tests;
