use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

pub const SYS42VM_SIG: &str = "51 56 8B F0 8B 46 04 85 C0 74 07 8B 4E 08 2B C8 75 05 E8 ?? ?? ?? ?? 8B 76 04 56 8B 74 24 10 E8 ?? ?? ?? ?? 5E 59 C2 04 00";

pub const ALICE2_PROBE: &str = "8B 4D 0C";

pub const ALICE2_SEQUENCE: &str =
    "8B 01 3D ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? 83 79 18 10 8D 51 04 72 02 8B 12";

pub const SP_TEXTDRAW: &str = "SP_TextDraw";
pub const SP_SETTEXTSPRITE: &str = "SP_SetTextSprite";

fn first_single_byte_instruction(bytes: &[u8], start: usize, limit: usize) -> Option<usize> {
    use iced_x86::{Decoder, DecoderOptions};
    let mut decoder = Decoder::new(32, bytes.get(start..limit)?, DecoderOptions::NONE);
    let mut offset = 0usize;
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.len() == 0 {
            return None;
        }
        if instruction.len() == 1 {
            return Some(start + offset);
        }
        offset += instruction.len();
    }
    None
}

fn push_register(c: u8) -> Option<Register> {
    match c & 0xf {
        0 => Some(Register::Eax),
        1 => Some(Register::Ecx),
        2 => Some(Register::Edx),
        3 => Some(Register::Ebx),
        4 => Some(Register::Esp),
        5 => Some(Register::Ebp),
        6 => Some(Register::Esi),
        7 => Some(Register::Edi),
        _ => None,
    }
}

fn read_text_union_a(ptr: usize) -> Vec<u8> {
    if ptr == 0 {
        return Vec::new();
    }
    let Some(capacity) = crate::engine::safe_read::u32(ptr.wrapping_add(0x14)) else {
        return Vec::new();
    };
    let Some(size) = crate::engine::safe_read::u32(ptr.wrapping_add(0x10)) else {
        return Vec::new();
    };
    let capacity = capacity as usize;
    let size = size as usize;
    let text_ptr = if capacity < 0x10 {
        ptr
    } else {
        let Some(text_ptr) = crate::engine::safe_read::usize(ptr) else {
            return Vec::new();
        };
        text_ptr
    };
    crate::engine::safe_read::bytes(text_ptr, size.min(0x10000)).unwrap_or_default()
}

pub fn system40_textunion_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let stack2 = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    let units = read_text_union_a(stack2.wrapping_add(4));
    buffer.assign_bytes(&units);
}

pub fn alice_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes().ends_with(b".asd") {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn system40_call(split_register: Register) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "System40",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(split_register),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn system40_textunion() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "System40",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(system40_textunion_fun),
            line_separator: &[],
        }
    }

    pub fn system40_indirect() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "System40",
            hook_type: HookType::DATA_INDIRECT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 8 },
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn sys42vm() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "System42",
            hook_type: HookType::USING_STRING | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 4 },
            ),
            split: None,
            filter: Some(alice_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AliceAdapter;

impl AliceAdapter {
    pub const fn name(self) -> &'static str {
        "Alice"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("Sys42VM.dll").matches_any(input)
                || FileEvidence::parse("SACTDX.dll").matches_any(input)
                || FileEvidence::parse("SACT2.dll").matches_any(input)
                || input
                    .files()
                    .iter()
                    .any(|f| f.to_ascii_lowercase().contains("engine.dll"))
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let match_alice = FileEvidence::parse("Sys42VM.dll").matches_any(input)
            || FileEvidence::parse("SACTDX.dll").matches_any(input)
            || FileEvidence::parse("SACT2.dll").matches_any(input)
            || input
                .files()
                .iter()
                .any(|f| f.to_ascii_lowercase().contains("engine.dll"));

        if match_alice {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_exports(input, None)
    }

    pub fn discover_with_exports(
        self,
        input: &dyn ScanInput,
        exports: Option<&dyn ExportInput>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();

        if let Some(sp_text_draw) = find_export(exports, SP_TEXTDRAW) {
            let sp_text_draw = sp_text_draw.address;
            for range in input.ranges().iter().filter(|r| r.executable) {
                if !range_contains(range, sp_text_draw) {
                    continue;
                }
                if let Some(candidate) = self.insert_alice_hook1(range, sp_text_draw) {
                    candidates.push(candidate);
                    break;
                }
            }
        }

        if let Some(sp_set_text_sprite) = find_export(exports, SP_SETTEXTSPRITE) {
            let sp_set_text_sprite = sp_set_text_sprite.address;
            for range in input.ranges().iter().filter(|r| r.executable) {
                if !range_contains(range, sp_set_text_sprite) {
                    continue;
                }
                if let Some(candidate) = self.insert_alice_hook2(range, sp_set_text_sprite) {
                    candidates.push(candidate);
                    break;
                }
            }
        }

        let pat = BytePattern::must_parse(SYS42VM_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::sys42vm(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }

    fn insert_alice_hook1(self, range: &ScanRange, sp_text_draw: usize) -> Option<HookCandidate> {
        let start = sp_text_draw.checked_sub(range.base)?;
        let end = range.bytes.len().min(start + 0x100);
        let mut i = start;
        while i < end {
            if range.bytes[i] == 0xe8 {
                let rel = u32::from_le_bytes(range.bytes.get(i + 1..i + 5)?.try_into().ok()?);
                let target = range
                    .base
                    .checked_add(i)?
                    .wrapping_add(5)
                    .wrapping_add(rel as usize);

                let s = first_single_byte_instruction(&range.bytes, start, end)?;
                let c = *range.bytes.get(s)?;
                let split_register = push_register(c)?;
                return Some(HookCandidate {
                    address: target,
                    config: HookConfig::system40_call(split_register),
                });
            }
            i += 1;
        }
        None
    }

    fn insert_alice_hook2(
        self,
        range: &ScanRange,
        sp_set_text_sprite: usize,
    ) -> Option<HookCandidate> {
        let start = sp_set_text_sprite.checked_sub(range.base)?;
        let end = range.bytes.len().min(start + 0x20);

        let probe = BytePattern::must_parse(ALICE2_PROBE);
        let hit = probe.find(&range.bytes[start..end]).map(|off| start + off);
        if let Some(a1) = hit {
            let end2 = range.bytes.len().min(a1 + 0x20);
            let sequence = BytePattern::must_parse(ALICE2_SEQUENCE);
            if sequence.find(&range.bytes[a1..end2]).is_some() {
                return Some(HookCandidate {
                    address: sp_set_text_sprite,
                    config: HookConfig::system40_textunion(),
                });
            }
        }

        Some(HookCandidate {
            address: sp_set_text_sprite,
            config: HookConfig::system40_indirect(),
        })
    }
}

fn find_export<'a>(
    exports: Option<&'a dyn ExportInput>,
    symbol: &str,
) -> Option<&'a super::ExportSymbol> {
    exports?
        .exports()
        .iter()
        .find(|e| e.symbol == symbol && e.address != 0)
}

fn range_contains(range: &ScanRange, addr: usize) -> bool {
    addr >= range.base && addr < range.base + range.bytes.len()
}

super::impl_engine_adapter!(AliceAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/alice.rs"]
mod tests;
