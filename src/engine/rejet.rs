use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_import_entry, main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub const FILE_EVIDENCE: &[&str] = &["gd.dat", "pf.dat", "sd.dat"];

const RESOURCE_EVIDENCE: &str = "Rejet株式会社";

pub const GDI_MODULE: &str = "gdi32.dll";
pub const EXTTEXT_SYMBOL: &str = "GetTextExtentPoint32A";

fn initial_check_files() -> Vec<FileEvidence> {
    FILE_EVIDENCE
        .iter()
        .map(|p| FileEvidence::parse(p))
        .collect()
}

pub fn is_tokyo(input: &dyn DetectionInput) -> bool {
    !check_file_all(input, &initial_check_files())
        && super::check::resource_contains(input, RESOURCE_EVIDENCE)
}

const SIG_REJET1: &str = "ff f0 0f c1 11 4a 85 d2 0f 8f";

const SIG_REJET2: &str = "ff f0 0f c1 11 4a 85 d2 7f 0a 8b 08 8b 11 50 8b 42 04 ff d0 8b 4c 24 14";

const GUARD_DWORD: u32 = 0xe820_2474;

const OFFSET_TYPE1: usize = 0x21;
const OFFSET_TYPE2: usize = 0x27;

const TYPE3_SCAN_START: usize = 0x10;
const TYPE3_SCAN_STOP: usize = 0x50;

const HOOK_OFF_TYPE1: i32 = -8;
const HOOK_OFF_TYPE2: i32 = -0xc;

pub fn rejet_tokyo_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    const SJIS_IDEOGRAPHIC_SPACE: &[u8] = b"\x81\x40";
    string_filter_bytes(buffer, SJIS_IDEOGRAPHIC_SPACE);
}

impl HookConfig {
    fn rejet_tokyo() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Rejet",
            hook_type: HookType::CODEC_ANSI_BE
                | HookType::USING_SPLIT
                | HookType::USING_STRING
                | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 0 },
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Edi),
                indirect: None,
            }),
            filter: Some(rejet_tokyo_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn rejet(offset: i32) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Rejet",
            hook_type: HookType::NO_CONTEXT | HookType::DATA_INDIRECT | HookType::FIXING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::BaseOffset(offset),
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
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

fn find_rejet_hook(range: &ScanRange, pattern: &str, hook_off: usize) -> Option<(usize, i32)> {
    let hook_offset = if hook_off == OFFSET_TYPE1 {
        HOOK_OFF_TYPE1
    } else {
        HOOK_OFF_TYPE2
    };
    let pat = BytePattern::must_parse(pattern);
    let mut cursor = range.base;
    let end = range.base.checked_add(range.bytes.len())?;
    loop {
        if cursor >= end {
            return None;
        }
        let rel = cursor.checked_sub(range.base)?;
        let window = &range.bytes[rel.min(range.bytes.len())..];
        let off = pat.find(window)?;
        let mut addr = range.base.checked_add(rel + off)?;
        addr = addr.checked_add(hook_off)?;

        let g = addr.checked_sub(3)?;
        let g_rel = g.checked_sub(range.base)?;
        let Ok(guard) = range
            .bytes
            .get(g_rel..g_rel.checked_add(4)?)?
            .try_into()
            .map(u32::from_le_bytes)
        else {
            return None;
        };
        if guard != GUARD_DWORD {
            cursor = addr;
            continue;
        }
        return Some((addr, hook_offset));
    }
}

fn find_rejet_hook3(range: &ScanRange) -> Option<usize> {
    let pat = BytePattern::must_parse(SIG_REJET2);
    let mut cursor = range.base;
    let end = range.base.checked_add(range.bytes.len())?;
    loop {
        if cursor >= end {
            return None;
        }
        let rel = cursor.checked_sub(range.base)?;
        let match_offset = pat.find(range.bytes.get(rel..)?)?;
        let match_start = range.base.checked_add(rel.checked_add(match_offset)?)?;
        let after_signature = match_start.checked_add(pat.len())?;
        let after_rel = after_signature.checked_sub(range.base)?;

        for i in TYPE3_SCAN_START..TYPE3_SCAN_STOP {
            let candidate_rel = after_rel.checked_add(i)?;
            let candidate = range.base.checked_add(candidate_rel)?;
            let push_edx_rel = candidate.checked_sub(1)?.checked_sub(range.base)?;
            let call_rel = candidate.checked_add(5)?.checked_sub(range.base)?;
            let Some(&push_edx) = range.bytes.get(push_edx_rel) else {
                continue;
            };
            let Some(&push_imm) = range.bytes.get(candidate_rel) else {
                continue;
            };
            let Some(&call) = range.bytes.get(call_rel) else {
                continue;
            };
            if push_edx == 0x52 && push_imm == 0x68 && call == 0xe8 {
                return Some(candidate);
            }
        }

        cursor = after_signature;
    }
}

pub fn insert_rejet(input: &dyn ScanInput) -> DiscoveryResult {
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some((address, offset)) = find_rejet_hook(range, SIG_REJET2, OFFSET_TYPE2) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::rejet(offset),
            }]);
        }
        if let Some((address, offset)) = find_rejet_hook(range, SIG_REJET1, OFFSET_TYPE1) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::rejet(offset),
            }]);
        }
        if let Some(address) = find_rejet_hook3(range) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::rejet(HOOK_OFF_TYPE2),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

pub fn insert_rejet_hook(input: &dyn ScanInput) -> DiscoveryResult {
    insert_rejet(input)
}

fn find_iat_call_reverse(range: &ScanRange, slot: usize) -> Option<usize> {
    let slot_bytes = (slot as u32).to_le_bytes();
    const CALL_DWORD_PTR: [u8; 2] = [0xff, 0x15];
    let bytes = [
        CALL_DWORD_PTR[0],
        CALL_DWORD_PTR[1],
        slot_bytes[0],
        slot_bytes[1],
        slot_bytes[2],
        slot_bytes[3],
    ];
    let pattern = BytePattern::from_bytes_mask(&bytes, &[u8::MAX; 6]).ok()?;
    let offset = pattern.rfind(&range.bytes)?;
    range.base.checked_add(offset)
}

pub fn insert_rejet_tokyo_hook(input: &dyn ScanInput, glyph: Option<usize>) -> DiscoveryResult {
    let Some(glyph) = glyph else {
        return DiscoveryResult::NoMatch;
    };
    let main_ranges = input.readable_main_ranges();
    let Some(module_base) = main_module_base(main_ranges) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(glyph_slot) = find_import_entry(main_ranges, module_base, glyph) else {
        return DiscoveryResult::NoMatch;
    };
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(addr) = find_iat_call_reverse(range, glyph_slot) else {
            continue;
        };
        let Some(faddr) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE) else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address: faddr,
            config: HookConfig::rejet_tokyo(),
        }]);
    }
    DiscoveryResult::NoMatch
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RejetAdapter;

impl RejetAdapter {
    pub const fn name(self) -> &'static str {
        "Rejet"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check_file_all(input, &initial_check_files()) || is_tokyo(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        insert_rejet_hook(input)
    }

    pub fn discover_tokyo(self, input: &dyn ScanInput, glyph: Option<usize>) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        insert_rejet_tokyo_hook(input, glyph)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/rejet.rs"]
mod tests;
