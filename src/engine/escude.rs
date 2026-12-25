use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;

pub const ESCUDE_SIG: &str = "76 0A 49 0F AF 48 0C";

fn read_u32(addr: usize) -> u32 {
    crate::engine::safe_read::u32(addr).unwrap_or(0)
}

fn read_u8(addr: usize) -> u8 {
    crate::engine::safe_read::u8(addr).unwrap_or(0)
}

pub fn escudeltrim(text_addr: usize) -> usize {
    let mut p = text_addr;
    if read_u8(p) == b'<' {
        while (read_u8(p) as i8) > 0 {
            if read_u8(p) == b'>' {
                return p + 1;
            }
            p += 1;
        }
    }
    text_addr
}

pub fn special_hook_escude(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let arg1 = unsafe { context.read_stack_slot(1) }.unwrap_or(0);

    if arg1 == 0 || arg1 == usize::MAX {
        return;
    }
    let text = read_u32(arg1 + 0x20) as usize;

    if text == 0 || read_u8(text) == 0 {
        return;
    }
    let trimmed = escudeltrim(text);
    if trimmed == 0 {
        return;
    }

    *split = Some(read_u32(arg1) as usize);
    let mut bytes = Vec::new();
    let mut p = trimmed;
    while bytes.len() < 16 * 1024 {
        let b = read_u8(p);
        if b == 0 {
            break;
        }
        bytes.push(b);
        p += 1;
    }
    buffer.assign_bytes(&bytes);
}

pub(crate) fn escude_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let arg = unsafe { context.read_stack_slot(1) }?;
    if arg == 0 || arg == usize::MAX {
        return None;
    }
    let text_field_address = arg.checked_add(0x20)?;
    let text = crate::engine::safe_read::usize(text_field_address)?;
    if text == 0 || read_u8(text) == 0 {
        return None;
    }
    let trimmed = escudeltrim(text);
    let prefix_len = trimmed.saturating_sub(text);
    let prefix = crate::engine::safe_read::bytes(text, prefix_len)?;

    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);

    let mut buffer = Vec::with_capacity(
        prefix
            .len()
            .saturating_add(translated.len())
            .saturating_add(1),
    );
    buffer.extend_from_slice(&prefix);
    buffer.extend_from_slice(translated);
    buffer.truncate(crate::protocol::TEXT_BUFFER_SIZE.saturating_sub(1));
    buffer.push(0);

    Some(EmbedWrite::memory(text_field_address, buffer))
}

pub fn escude_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let bytes = string_replace_all(buffer.as_bytes(), b"<r>", b"\n");
    let bytes = re_sub_bytes(&bytes, r"<ruby(.*?)>(.*?)</ruby>", "$2");
    buffer.assign_bytes(&bytes);
}

fn string_replace_all(input: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i + from.len() <= input.len() {
        if &input[i..i + from.len()] == from {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out.extend_from_slice(&input[i.min(input.len())..]);
    out
}

impl HookConfig {
    pub fn escude() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Escude",
            hook_type: HookType::USING_STRING
                | HookType::USING_SPLIT
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(escude_filter),
            text_fun: Some(special_hook_escude),
            line_separator: &[b'<' as u16, b'r' as u16],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EscudeAdapter;

impl EscudeAdapter {
    pub const fn name(self) -> &'static str {
        "Escude"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("configure.cfg").matches_any(input)
                && FileEvidence::parse("gfx.bin").matches_any(input)
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let has_cfg = FileEvidence::parse("configure.cfg").matches_any(input);
        let has_gfx = FileEvidence::parse("gfx.bin").matches_any(input);

        if has_cfg && has_gfx {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(ESCUDE_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(fn_addr) = range.base.checked_add(offset).and_then(|addr| {
                    find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                }) {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::escude(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(EscudeAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/escude.rs"]
mod tests;
