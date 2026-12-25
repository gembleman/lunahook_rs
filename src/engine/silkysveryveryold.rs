use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{find_enclosing_aligned_function, find_funcstart};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use std::sync::Mutex;

const SIG_OLD: &str = "8B ?? ?? 03 ?? ?? 33 ?? 8A 02 83 ?? 5C 0F 85 ?? ?? ?? ?? 8B ?? ?? 03 ?? ?? 33 ?? 8A ?? 01 83 ?? 6E";
const SIG_FOB2: &str = "53 56 8B F1 8B DE 8D 4B 01 8D A4 24 00 00 00 00 8A 03 43 84 C0 75 ?? 2B D9 B8 A8 00 00 00 3B D8 68 AC 00 00 00";
const SIG_BIRD: &str = "8B 45 F4 33 C9 8A 88 ?? ?? ?? ?? 81 F9 81 00 00 00 0F 85 ?? ?? ?? ?? 8B 55 F4 33 C0 8A 82 ?? ?? ?? ?? 83 F8 75 74 14 8B 4D F4 33 D2 8A 91 ?? ?? ?? ?? 83 FA 77 0F 85 ?? ?? ?? ?? 8B 45 F4 50";

const SIG_OLD2_ANCHOR: &str = "66 81 3C 55 04 21 45 00 73 74";

const SIG_OLD2_CALL: &str =
    "33 ?? 66 8B ?? ?? ?? ?? ?? ?? 03 ?? 8D ?? ?? ?? ?? ?? ?? ?? E8 ?? ?? ?? ??";

const SIG_OLD2_CALL_LEN: usize = 25;

const CALL_INSTRUCTION_LEN: usize = 5;

const OLD2_CALL_WINDOW: usize = 0x100;

static SILKYSX_NEWLINE_FIRST: Mutex<bool> = Mutex::new(false);

fn normalize_silkysx_text(bytes: &[u8]) -> (Vec<u8>, bool) {
    let replaced = crate::stringutils::str_replace_shiftjis(
        bytes,
        &[0x84, 0xa5, 0x84, 0xa7],
        &[0x81, 0x5b, 0x81, 0x5b],
    );
    let replaced = crate::stringutils::str_replace_shiftjis(&replaced, b"\\n", b"\n");

    let mut result = Vec::with_capacity(replaced.len());
    let mut has_first_newline = false;
    for &byte in &replaced {
        if byte == b'\n' {
            if !has_first_newline {
                result.push(byte);
                has_first_newline = true;
            }
        } else {
            result.push(byte);
        }
    }

    let newline_first = result.first() == Some(&b'\n');
    if newline_first {
        result.remove(0);
    }
    (result, newline_first)
}

pub fn silkysx_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let (result, newline_first) = normalize_silkysx_text(buffer.as_bytes());
    *SILKYSX_NEWLINE_FIRST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = newline_first;

    buffer.assign_bytes(&result);
}

pub(crate) fn silkysx_embed_callback(
    config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let newline_first = *SILKYSX_NEWLINE_FIRST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let bytes = build_embed_bytes(translated, newline_first);

    match config.extraction.source {
        ExtractionSource::Stack(StackSlot::X86(slot)) => {
            let slot_address = context.stack_slot_address(slot.0)?;
            Some(EmbedWrite::memory(slot_address, bytes))
        }
        ExtractionSource::Register(register) => Some(EmbedWrite::register(register, bytes)),
        _ => None,
    }
}

fn build_embed_bytes(translated: &[u8], newline_first: bool) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);

    let mut bytes = Vec::with_capacity(translated.len() + 3);
    if newline_first {
        bytes.extend_from_slice(b"\\n");
    }
    bytes.extend_from_slice(translated);
    bytes.push(0);
    bytes
}

fn embedded_config(name: &'static str, source: ExtractionSource) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name,
        hook_type: HookType::USING_STRING
            .union(HookType::EMBED_ABLE)
            .union(HookType::EMBED_AFTER_NEW)
            .union(HookType::EMBED_DYNA_SJIS),
        extraction: ExtractionSpec::new(
            source,
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[b'\\' as u16, b'n' as u16],
    }
}

impl HookConfig {
    pub fn silkysveryveryold_old() -> Self {
        embedded_config(
            "SilkysX",
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
        )
    }

    pub fn silkysveryveryold_fob2() -> Self {
        embedded_config("SilkysX", ExtractionSource::Register(Register::Ecx))
    }

    pub fn silkysveryveryold_bird() -> Self {
        embedded_config(
            "SilkysX",
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
        )
    }

    pub fn silkysveryveryold_old2() -> Self {
        HookConfig {
            architecture: Architecture::X86,
            name: "SilkysX",
            hook_type: HookType::USING_STRING
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_DYNA_SJIS),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(silkysx_filter),
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SilkysVeryVeryOldAdapter;

impl SilkysVeryVeryOldAdapter {
    pub const fn name(self) -> &'static str {
        "Silkysveryveryold"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let sys_ifl = input.files().iter().any(|path| {
            let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".ifl") && lower.contains("sys")
        });
        if sys_ifl {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        use super::config::first_success;
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        first_success(vec![
            Box::new(move || strategy_old(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || strategy_fob2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || strategy_bird(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || strategy_old2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn strategy_old(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let pat = BytePattern::must_parse(SIG_OLD);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(func) = find_enclosing_aligned_function(range, addr, 0x800) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: func,
                config: HookConfig::silkysveryveryold_old(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

fn strategy_fob2(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let pat = BytePattern::must_parse(SIG_FOB2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: addr,
                config: HookConfig::silkysveryveryold_fob2(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

fn strategy_bird(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let pat = BytePattern::must_parse(SIG_BIRD);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(func) = find_funcstart(range, addr, 0x100) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: func,
                config: HookConfig::silkysveryveryold_bird(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

fn strategy_old2(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let anchor = BytePattern::must_parse(SIG_OLD2_ANCHOR);
    let call_pat = BytePattern::must_parse(SIG_OLD2_CALL);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for anchor_offset in anchor.scan(&range.bytes) {
            let window_end = anchor_offset
                .saturating_add(OLD2_CALL_WINDOW)
                .min(range.bytes.len());
            if anchor_offset >= window_end {
                continue;
            }
            let Some(call_rel_offset) = call_pat.find(&range.bytes[anchor_offset..window_end])
            else {
                continue;
            };
            let call_offset = anchor_offset + call_rel_offset;
            let Some(call_instr_offset) =
                call_offset.checked_add(SIG_OLD2_CALL_LEN - CALL_INSTRUCTION_LEN)
            else {
                continue;
            };
            let Some(rel_bytes) = range
                .bytes
                .get(call_instr_offset + 1..call_instr_offset + CALL_INSTRUCTION_LEN)
            else {
                continue;
            };
            let rel = u32::from_le_bytes(rel_bytes.try_into().expect("4 bytes"));
            let Some(call_instr_addr) = range.base.checked_add(call_instr_offset) else {
                continue;
            };
            let target = (call_instr_addr as u32)
                .wrapping_add(CALL_INSTRUCTION_LEN as u32)
                .wrapping_add(rel) as usize;
            candidates.push(HookCandidate {
                address: target,
                config: HookConfig::silkysveryveryold_old2(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

super::impl_engine_adapter!(SilkysVeryVeryOldAdapter);

#[cfg(test)]
#[path = "../../tests/unit/engine/silkysveryveryold.rs"]
mod tests;
