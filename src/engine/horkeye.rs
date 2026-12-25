use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::reverse_find_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG_6: &str = "83 C2 6C 52 E8";

const SIG_6_START: &str = "6A FF";

const HORKEYE6_BACK: usize = 0x1000;

const HORKEYE_MAIN_SIG: &str = "89 6C 24 24 89 74 24 0C 89 4C 24 18 8A 0C 1A";
const HORKEYE_MAIN_ADDR_OFFSET: usize = 12;

const HORKEYE2_SIG: &str = "83 EC ?? A1 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 03 C0";

const HORKEYE3_SIG: &str =
    "55 8D AC 24 ?? ?? ?? ?? 81 EC ?? ?? ?? ?? 6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 38";

const HORKEYE4_SIG: &str = "F7 D8 1B C0 83 C0 02";
const HORKEYE4_BETTER_SIG: &str = "8B ?? ?? ?? A1 ?? ?? ?? ?? 83 C4 ?? 8B ??";
const HORKEYE4_BETTER_BACK: usize = 0x100;

const HORKEYE_LINE_SEPARATOR: &[u16] = &[b'[' as u16, b'n' as u16, b']' as u16];

const RUBY_MARKER: [u8; 2] = [0x81, 0x7a];

const HORKEYE_TEXT_LIMIT: usize = 8 * 1024;

fn read_negative_stack_offset(context: &HookContext, offset: isize) -> Option<usize> {
    #[cfg(target_arch = "x86")]
    {
        match offset {
            -1 => Some(context.eflags),
            -2 => Some(context.eax),
            -3 => Some(context.ecx),
            -4 => Some(context.edx),
            -5 => Some(context.ebx),
            -6 => Some(context.esp),
            -7 => Some(context.ebp),
            -8 => Some(context.esi),
            -9 => Some(context.edi),
            _ => None,
        }
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = (context, offset);
        None
    }
}

fn read_stack_offset(context: &HookContext, offset: isize) -> Option<usize> {
    if offset < 0 {
        return read_negative_stack_offset(context, offset);
    }
    if context.stack.is_null() {
        return None;
    }
    Some(unsafe { context.stack.offset(offset).read() })
}

fn horkeye_trim_prefix(full: &[u8]) -> &[u8] {
    match full
        .windows(RUBY_MARKER.len())
        .position(|window| window == RUBY_MARKER)
    {
        Some(marker_pos) => {
            let consumed = marker_pos + RUBY_MARKER.len();
            let remaining = full.len() - consumed;
            if remaining != 0 {
                &full[consumed..]
            } else {
                &full[..0]
            }
        }
        None => full,
    }
}

const HORKEYE_EBX_OFFSET: isize = -4 - 1;
const HORKEYE4_EAX_OFFSET: isize = -1 - 1;

fn horkeye_before(context: &HookContext, offset: isize) -> Option<Vec<u8>> {
    let ptr = read_stack_offset(context, offset)?;
    if ptr == 0 {
        return None;
    }
    let full = crate::engine::safe_read::c_string(ptr, HORKEYE_TEXT_LIMIT);
    Some(horkeye_trim_prefix(&full).to_vec())
}

fn horkeye_text_fun_at(context: &HookContext, buffer: &mut FilterBuffer, offset: isize) {
    if let Some(bytes) = horkeye_before(context, offset) {
        buffer.assign_vec(bytes);
    }
}

pub fn horkeye_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    horkeye_text_fun_at(context, buffer, HORKEYE_EBX_OFFSET);
}

pub fn horkeye_offset1_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    horkeye_text_fun_at(context, buffer, 1);
}

pub fn horkeye4_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    horkeye_text_fun_at(context, buffer, HORKEYE4_EAX_OFFSET);
}

fn horkeye_rebuild(original: &[u8], translated: &[u8]) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let lensave = original.len();
    let mut new_data = translated.to_vec();

    if let Some(marker_pos) = original
        .windows(RUBY_MARKER.len())
        .position(|window| window == RUBY_MARKER)
    {
        let consumed = marker_pos + RUBY_MARKER.len();
        if lensave != consumed {
            let mut combined = original[..consumed].to_vec();
            combined.extend_from_slice(&new_data);
            new_data = combined;
        }
    }

    if new_data.len() < lensave {
        new_data.resize(lensave, b' ');
    }
    new_data.truncate(lensave);
    new_data
}

fn horkeye_after(context: &HookContext, offset: isize, translated: &[u8]) -> Option<EmbedWrite> {
    let ptr = read_stack_offset(context, offset)?;
    if ptr == 0 {
        return None;
    }
    let original = crate::engine::safe_read::c_string(ptr, HORKEYE_TEXT_LIMIT);
    if original.is_empty() {
        return None;
    }
    let bytes = horkeye_rebuild(&original, translated);
    Some(EmbedWrite::in_place(ptr, bytes))
}

pub(crate) fn horkeye_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    horkeye_after(context, HORKEYE_EBX_OFFSET, translated)
}

pub(crate) fn horkeye_offset1_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    horkeye_after(context, 1, translated)
}

pub(crate) fn horkeye4_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    horkeye_after(context, HORKEYE4_EAX_OFFSET, translated)
}

const HORKEYE_N_MARK: &[u8; 3] = b"[n]";

pub fn horkeye_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let mut bytes = buffer.as_bytes().to_vec();

    if let Some(comma) = bytes.iter().position(|&byte| byte == b',')
        && let Some(marker_rel) = bytes[comma..]
            .windows(RUBY_MARKER.len())
            .position(|window| window == RUBY_MARKER)
    {
        let marker_start = comma + marker_rel;
        bytes.drain(comma..marker_start);
    }

    while bytes.len() >= HORKEYE_N_MARK.len() {
        let Some(pos) = bytes
            .windows(HORKEYE_N_MARK.len())
            .position(|window| window == HORKEYE_N_MARK)
        else {
            break;
        };
        bytes.drain(pos..pos + HORKEYE_N_MARK.len());
    }

    buffer.assign_vec(bytes);
}

impl HookConfig {
    pub fn horkeye6() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "HorkEye6",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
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

    pub fn horkeye_main() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "HorkEye",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::FIXING_SPLIT
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ebx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(horkeye_filter),
            text_fun: Some(horkeye_text_fun),
            line_separator: HORKEYE_LINE_SEPARATOR,
        }
    }

    pub fn horkeye_offset1(name: &'static str) -> Self {
        Self {
            architecture: Architecture::X86,
            name,
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(horkeye_offset1_text_fun),
            line_separator: &[],
        }
    }

    pub fn horkeye4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "HorkEye4",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(horkeye4_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HorkEyeAdapter;

fn find_in_range(
    pattern: &BytePattern,
    range: &ScanRange,
    from: usize,
    to: usize,
) -> Option<usize> {
    let start_idx = from.saturating_sub(range.base).min(range.bytes.len());
    let stop_idx = to.saturating_sub(range.base).min(range.bytes.len());
    if start_idx >= stop_idx {
        return None;
    }
    let offset = pattern.find(&range.bytes[start_idx..stop_idx])?;
    range.base.checked_add(start_idx + offset)
}

fn discover_horkeye_main(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(HORKEYE_MAIN_SIG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pattern.find(&range.bytes) {
            let address = range
                .base
                .checked_add(offset)?
                .checked_add(HORKEYE_MAIN_ADDR_OFFSET)?;
            return Some(HookCandidate {
                address,
                config: HookConfig::horkeye_main(),
            });
        }
    }
    None
}

fn discover_horkeye2(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(HORKEYE2_SIG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pattern.find(&range.bytes) {
            let address = range.base.checked_add(offset)?;
            return Some(HookCandidate {
                address,
                config: HookConfig::horkeye_offset1("HorkEye2"),
            });
        }
    }
    None
}

fn discover_horkeye3(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pattern = BytePattern::must_parse(HORKEYE3_SIG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pattern.find(&range.bytes) {
            let address = range.base.checked_add(offset)?;
            return Some(HookCandidate {
                address,
                config: HookConfig::horkeye_offset1("HorkEye3"),
            });
        }
    }
    None
}

fn discover_horkeye4(input: &dyn ScanInput) -> Option<HookCandidate> {
    let primary = BytePattern::must_parse(HORKEYE4_SIG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = primary.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base.checked_add(offset)?;
        let better = BytePattern::must_parse(HORKEYE4_BETTER_SIG);
        let address = find_in_range(
            &better,
            range,
            match_addr.saturating_sub(HORKEYE4_BETTER_BACK),
            match_addr,
        )
        .or_else(|| {
            crate::engine::scan::find_enclosing_aligned_function(
                range,
                match_addr,
                crate::engine::scan::MAX_FUNCTION_SIZE,
            )
        })?;
        return Some(HookCandidate {
            address,
            config: HookConfig::horkeye4(),
        });
    }
    None
}

fn discover_horkeye6(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pat = BytePattern::must_parse(SIG_6);
    let start = BytePattern::must_parse(SIG_6_START);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base + offset;
        let Some(hook_addr) = reverse_find_in_range(&start, range, match_addr, HORKEYE6_BACK)
        else {
            continue;
        };
        return Some(HookCandidate {
            address: hook_addr,
            config: HookConfig::horkeye6(),
        });
    }
    None
}

impl HorkEyeAdapter {
    pub const fn name(self) -> &'static str {
        "HorkEye6"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        candidates.extend(discover_horkeye_main(input).or_else(|| discover_horkeye2(input)));
        candidates.extend(discover_horkeye3(input));
        candidates.extend(discover_horkeye4(input));
        candidates.extend(discover_horkeye6(input));

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(HorkEyeAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/horkeye.rs"]
mod tests;
