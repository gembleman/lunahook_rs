use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function, reverse_find_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;
use crate::text::TextReadOptions;

const CMP_BL_SIG: &str = "80 FB A0";

const PROLOGUE: &str = "83 EC 08";

const CMP_CL_SIG: &str = "80 F9 ??";

const MOV_EAX_HEAD: u8 = 0xb8;

const HEAD_WINDOW: usize = 0x20;

const PARSER_SIG: &str = "83 C4 0C 83 C1 1E 80 FB 81 89 ?? ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? 8A 44 24 08 3C 76 74 08 3C 78 0F 85 ?? ?? ?? ??";

const COPY_SIG: &str = "8B 15 ?? ?? ?? ?? 56 BE ?? ?? ?? ?? 8B 0C 95 ?? ?? ?? ?? 8A 01 84 C0 74 ?? 2B CE 88 06 8A 44 31 01 46 84 C0 75 ??";

const COPY_HOOK_OFFSET: usize = 19;

pub fn parser_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::Mutex;
    static LAST: Mutex<Option<Vec<u8>>> = Mutex::new(None);
    let bytes = buffer.as_bytes().to_vec();
    let mut last = LAST.lock().expect("_056 filter mutex");
    if last.as_ref() == Some(&bytes) {
        buffer.clear();
        return;
    }
    *last = Some(bytes);
}

pub fn hash_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let out = re_sub_bytes(buffer.as_bytes(), r"#", "");
    buffer.assign_bytes(&out);
}

impl HookConfig {
    pub fn unisonshift2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "UnisonShift2",
            hook_type: HookType::empty(),
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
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

    pub fn unisonshift3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "UnisonShift3",
            hook_type: HookType::DIRECT_READ,
            extraction: ExtractionSpec {
                source: ExtractionSource::DirectRead,
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(hash_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn parser_056() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "_056",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(parser_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn unisonshift4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "UnisonShift4",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(hash_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UnisonShift2Adapter;

impl UnisonShift2Adapter {
    pub const fn name(self) -> &'static str {
        "UnisonShift2"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("PIC.*"),
                FileEvidence::parse("TP.*"),
                FileEvidence::parse("GR.*"),
                FileEvidence::parse("BGM.*"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn insert_2(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let pat = BytePattern::must_parse(CMP_BL_SIG);
        let prologue = BytePattern::must_parse(PROLOGUE);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(prologue_addr) = reverse_find_in_range(&prologue, range, addr, 0x100)
                else {
                    continue;
                };
                out.push(HookCandidate {
                    address: prologue_addr,
                    config: HookConfig::unisonshift2(),
                });
            }
        }
        out
    }

    fn insert_3(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let pat = BytePattern::must_parse(CMP_CL_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(cmp_idx) = offset.checked_sub(5) else {
                    continue;
                };

                let mut head_idx = None;
                let look_start = cmp_idx.saturating_sub(HEAD_WINDOW);
                for i in (look_start..=cmp_idx).rev() {
                    if range.bytes[i] == MOV_EAX_HEAD && range.bytes.get(i + 4).copied() == Some(0)
                    {
                        head_idx = Some(i);
                        break;
                    }
                }
                let Some(head_idx) = head_idx else {
                    continue;
                };

                let imm_addr = head_idx + 1;
                let Some(raddr) = read_u32_at(&range.bytes, imm_addr) else {
                    continue;
                };
                let raddr = raddr as usize;

                if !(raddr > range.base && raddr < range.base + range.bytes.len()) {
                    continue;
                }
                out.push(HookCandidate {
                    address: raddr,
                    config: HookConfig::unisonshift3(),
                });
            }
        }
        out
    }

    fn parser_056(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let pat = BytePattern::must_parse(PARSER_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) =
                    find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                out.push(HookCandidate {
                    address: function,
                    config: HookConfig::parser_056(),
                });
            }
        }
        out
    }

    fn h1(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let pat = BytePattern::must_parse(COPY_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset + COPY_HOOK_OFFSET) else {
                    continue;
                };
                out.push(HookCandidate {
                    address: addr,
                    config: HookConfig::unisonshift4(),
                });
            }
        }
        out
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Self::insert_2(input);
        candidates.extend(Self::insert_3(input));
        candidates.extend(Self::parser_056(input));
        candidates.extend(Self::h1(input));
        DiscoveryResult::from_candidates(candidates)
    }
}

fn read_u32_at(bytes: &[u8], idx: usize) -> Option<u32> {
    if idx + 4 > bytes.len() {
        return None;
    }
    Some(u32::from_le_bytes(bytes[idx..idx + 4].try_into().ok()?))
}

super::impl_engine_adapter!(UnisonShift2Adapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/unisonshift2.rs"]
mod tests;
