use super::check::{FileEvidence, check_file_any};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, reverse_find_in_range_aligned,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::{re_sub_ansi, re_sub_bytes};
use crate::text::TextReadOptions;

const MAIN_SIG: &str = "8A 11 83 C1 01 84 D2 75 F7 2B 4C 24 24 03 C1 80 38 81 75 ?? 8A 40 01 3C 75 0F 84 ?? ?? ?? ?? 3C 77 0F 84 ?? ?? ?? ?? 3C 69 74 ??";

const CHOICE_SIG: &str =
    "C1 E0 0C 99 81 E2 FF 0F 00 00 03 C2 8B 96 10 02 00 00 C1 F8 0C 2D FF 0F 00 00 C1 F8 0C 2B D0";

const PROLOGUE: &str = "CC CC 53";

const PROLOGUE_WINDOW: usize = 0x100;

pub fn r11_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let mut out = Vec::new();
    {
        let bytes = buffer.as_bytes();
        let mut i = 0;
        while i + 5 <= bytes.len() {
            if &bytes[i..i + 3] == b"%XS" {
                i += 5;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        out.extend_from_slice(&bytes[i.min(bytes.len())..]);
    }

    let out = re_sub_ansi(&out, hp, r"\{(.*?):(.*?)\}", Some(1));
    let out = re_sub_ansi(&out, hp, r"\{(.*?);(.*?)\}", Some(1));

    let out = re_sub_bytes(&out, r"%[A-Z]+", "");
    buffer.assign_bytes(&out);
}

fn is_control_char(byte: u8) -> bool {
    byte.is_ascii_uppercase()
}

fn control_token_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'%') {
        return None;
    }
    let mut end = start + 1;
    while bytes.get(end).is_some_and(|byte| is_control_char(*byte)) {
        end += 1;
    }
    (end > start + 1).then_some(end)
}

fn prefix_end(bytes: &[u8]) -> usize {
    let mut end = 0;
    while let Some(next) = control_token_end(bytes, end) {
        end = next;
    }
    end
}

fn suffix_start(bytes: &[u8]) -> usize {
    let mut start = bytes.len();
    loop {
        let mut token_start = start;
        while token_start > 0
            && bytes
                .get(token_start - 1)
                .is_some_and(|byte| is_control_char(*byte))
        {
            token_start -= 1;
        }
        if token_start == 0 || bytes[token_start - 1] != b'%' {
            break;
        }
        start = token_start - 1;
    }
    start
}

const TWO_FULLWIDTH_SPACES_CP932: [u8; 4] = [0x81, 0x40, 0x81, 0x40];

pub(crate) fn r11_embed(context: &HookContext, translated: &[u8]) -> Option<EmbedWrite> {
    let slot_address = context.stack_slot_address(1)?;
    let origin_address = crate::engine::safe_read::usize(slot_address)?;
    if origin_address == 0 {
        return None;
    }
    let origin =
        crate::engine::safe_read::c_string(origin_address, crate::protocol::TEXT_BUFFER_SIZE);
    if origin.is_empty() {
        return None;
    }

    let prefix = &origin[..prefix_end(&origin)];
    let suffix = &origin[suffix_start(&origin)..];
    let mut buffer = Vec::with_capacity(
        prefix
            .len()
            .saturating_add(translated.len())
            .saturating_add(suffix.len()),
    );
    buffer.extend_from_slice(prefix);
    for &byte in translated {
        if byte == 0 {
            break;
        }
        if byte == b' ' {
            buffer.extend_from_slice(&TWO_FULLWIDTH_SPACES_CP932);
        } else {
            buffer.push(byte);
        }
    }
    buffer.extend_from_slice(suffix);
    buffer.truncate(crate::protocol::TEXT_BUFFER_SIZE.saturating_sub(1));
    buffer.push(0);

    Some(EmbedWrite::memory(slot_address, buffer))
}

pub(crate) fn r11_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    r11_embed(context, translated)
}

impl HookConfig {
    pub fn r11_main() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "R11",
            hook_type: HookType::USING_STRING | HookType::EMBED_ABLE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(r11_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn r11_choice() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "R11",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(r11_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct R11Adapter;

impl R11Adapter {
    pub const fn name(self) -> &'static str {
        "R11"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_any(
            input,
            &[
                FileEvidence::parse("FILE/bg.afs"),
                FileEvidence::parse("FILE/bgm.afs"),
                FileEvidence::parse("FILE/bgmpc.afs"),
                FileEvidence::parse("FILE/chr.afs"),
                FileEvidence::parse("FILE/etc.afs"),
                FileEvidence::parse("FILE/ev.afs"),
                FileEvidence::parse("FILE/file.afs"),
                FileEvidence::parse("FILE/mac.afs"),
                FileEvidence::parse("FILE/se.afs"),
                FileEvidence::parse("FILE/voice.afs"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn maintext(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(MAIN_SIG);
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
                candidates.push(HookCandidate {
                    address: function,
                    config: HookConfig::r11_main(),
                });
            }
        }
        candidates
    }

    fn sentakushi(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(CHOICE_SIG);
        let prologue = BytePattern::must_parse(PROLOGUE);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(prologue_addr) =
                    reverse_find_in_range_aligned(&prologue, range, addr, PROLOGUE_WINDOW, 2, true)
                else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: prologue_addr,
                    config: HookConfig::r11_choice(),
                });
            }
        }
        candidates
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Self::maintext(input);
        candidates.extend(Self::sentakushi(input));
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(R11Adapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/r11.rs"]
mod tests;
