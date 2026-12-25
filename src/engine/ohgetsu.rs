use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_funcstart;
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_replacer_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_ansi;
use crate::text::TextReadOptions;

const SIG_HOOK1: &str = "8b ?? 10 8b ?? 0c 8b ?? 08 8b ?? c1 ?? 02 f3 a5 8b ?? 83 ?? 03 f3 a4 8b ?? 08 03 ?? 10 c6 ?? 00";

const SIG_HOOK2: &str = "8b ?? 08 0f ?? 08 c1 ?? 08 8b ?? 08 0f b6 42 01 0b ??";

const SIG_6: &str = "6a 46 8b 4d f4 6b c9 46 81 c1 ?? ?? ?? ?? 51 8b 55 f4 83 ea 05 6b d2 46 81 c2 ?? ?? ?? ?? 52 e8";

const SIG_5: &str = "6a 20 6a 00 68 ?? ?? ?? ?? e8 ?? ?? ?? ?? 83 c4 0c 68 40 01 00 00 6a 00 68 ?? ?? ?? ?? e8 ?? ?? ?? ??";

const SIG_4: &str = "3d 00 02 ff ff ?? ?? 3d 01 02 ff ff ?? ?? 3d 02 02 ff ff ?? ??";

const SIG_H8: &str = "53 56 57 68 04 04 00 00 E8 AE 11 01 00 8B 7C 24 18 8B D0 8B 44 24 14 83 C9 FF 89 02 33 C0 83 C4 04 8D 5A 04 F2 AE F7 D1 2B F9 52 8B C1 8B F7 8B FB C1 E9 02 F3 A5 8B C8 83 E1 03 F3 A4 8B 0D 94 0D 44 00 E8 08 13 00 00 8B 0D 94 0D 44 00 5F 5E 5B 83 79 14 64 7E 1D E8 A4 14 00 00 85 C0 74 09 50 E8 4A 11 01 00 83 C4 04 8B 0D 94 0D 44 00 E9 3C 13 00 00 C3";

const SIG5_BUFFER_OFFSET: usize = 25;

fn read_bytes(addr: usize, size: usize, cap: usize) -> Vec<u8> {
    let size = size.min(cap);
    if size == 0 {
        return Vec::new();
    }
    crate::engine::safe_read::bytes(addr, size).unwrap_or_default()
}

pub fn ohgetsu_hook1(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let text = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    let size = unsafe { context.read_stack_slot(3) }.unwrap_or(0);
    *split = unsafe { context.read_stack_slot(0) };
    buffer.assign_bytes(&read_bytes(text, size, 16 * 1024));
}

pub fn ohgetsu_hook2(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    *split = unsafe { context.read_stack_slot(0) };
    let text = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    let size = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    buffer.assign_bytes(&read_bytes(text, size, 16 * 1024));
}

fn ohgetsu_pipe_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_replacer_bytes(buffer, b"||", b"\n");
}

fn ohgetsu_vtag_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let bytes = re_sub_ansi(buffer.as_bytes(), hp, r"@v\d+", None);
    buffer.assign_bytes(&bytes);
}

const ANSI_READ: TextReadOptions = TextReadOptions::null_terminated(16 * 1024);

fn ansi_spec(source: ExtractionSource) -> ExtractionSpec {
    ExtractionSpec {
        source,
        encoding: SourceEncoding::Ansi { codepage: 0 },
        read: ANSI_READ,
        indirect: Indirection::Direct,
        length_offset: None,
        padding: 0,
    }
}

impl HookConfig {
    pub fn ohgetsu_hook1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Ohgetsu",
            hook_type: HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))),
            split: None,
            filter: None,
            text_fun: Some(ohgetsu_hook1),
            line_separator: &[],
        }
    }

    pub fn ohgetsu_hook2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Ohgetsu",
            hook_type: HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: Some(ohgetsu_hook2),
            line_separator: &[],
        }
    }

    pub fn ohgetsu_6() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Ohgetsu",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: ANSI_READ,
                indirect: Indirection::Direct,
                length_offset: std::num::NonZeroI16::new(2),
                padding: 0,
            },
            split: None,
            filter: Some(ohgetsu_pipe_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn ohgetsu_5() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Ohgetsu",
            hook_type: HookType::DIRECT_READ,
            extraction: ExtractionSpec {
                source: ExtractionSource::DirectRead,
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: ANSI_READ,
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(ohgetsu_pipe_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn ohgetsu_4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Basil2",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::EMBED_DYNA_SJIS,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn ohgetsu_h8() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Ohgetsu",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))),
            split: None,
            filter: Some(ohgetsu_vtag_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OhgetsuAdapter;

impl OhgetsuAdapter {
    pub const fn name(self) -> &'static str {
        "Ohgetsu"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("script.pac"),
                FileEvidence::parse("se.pac"),
                FileEvidence::parse("visual.pac"),
                FileEvidence::parse("voice*.pac"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        super::config::first_success(vec![
            Box::new(|| hook1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| hook2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| six(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| five(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| four(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| h8(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn first_match<'a>(input: &'a dyn ScanInput, sig: &'a str) -> Option<(usize, &'a ScanRange)> {
    let pat = BytePattern::must_parse(sig);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return Some((range.base + offset, range));
        }
    }
    None
}

fn hook1(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_HOOK1) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = super::scan::find_enclosing_aligned_function(range, addr, 0x1000) else {
        return DiscoveryResult::NoMatch;
    };
    DiscoveryResult::Found(vec![HookCandidate {
        address: func,
        config: HookConfig::ohgetsu_hook1(),
    }])
}

fn hook2(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_HOOK2) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = super::scan::find_enclosing_aligned_function(range, addr, 0x1000) else {
        return DiscoveryResult::NoMatch;
    };
    DiscoveryResult::Found(vec![HookCandidate {
        address: func,
        config: HookConfig::ohgetsu_hook2(),
    }])
}

fn six(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_6) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = find_funcstart(range, addr, 0x100) else {
        return DiscoveryResult::NoMatch;
    };
    DiscoveryResult::Found(vec![HookCandidate {
        address: func,
        config: HookConfig::ohgetsu_6(),
    }])
}

fn five(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_5) else {
        return DiscoveryResult::NoMatch;
    };
    let buffer_addr = read_u32(range, addr + SIG5_BUFFER_OFFSET).unwrap_or(0) as usize;
    if buffer_addr == 0 {
        return DiscoveryResult::NoMatch;
    }
    DiscoveryResult::Found(vec![HookCandidate {
        address: buffer_addr,
        config: HookConfig::ohgetsu_5(),
    }])
}

fn four(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, range)) = first_match(input, SIG_4) else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func) = super::scan::find_enclosing_aligned_function(range, addr, 0x1000) else {
        return DiscoveryResult::NoMatch;
    };
    DiscoveryResult::Found(vec![HookCandidate {
        address: func,
        config: HookConfig::ohgetsu_4(),
    }])
}

fn h8(input: &dyn ScanInput) -> DiscoveryResult {
    let Some((addr, _range)) = first_match(input, SIG_H8) else {
        return DiscoveryResult::NoMatch;
    };
    DiscoveryResult::Found(vec![HookCandidate {
        address: addr,
        config: HookConfig::ohgetsu_h8(),
    }])
}

fn read_u32(range: &ScanRange, addr: usize) -> Option<u32> {
    let idx = addr.checked_sub(range.base)?;
    Some(u32::from_le_bytes([
        *range.bytes.get(idx)?,
        *range.bytes.get(idx + 1)?,
        *range.bytes.get(idx + 2)?,
        *range.bytes.get(idx + 3)?,
    ]))
}

super::impl_engine_adapter!(OhgetsuAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/ohgetsu.rs"]
mod tests;
