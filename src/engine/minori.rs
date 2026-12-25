use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{
    FilterBuffer, all_ascii_bytes, char_replacer_bytes, string_char_replacer_bytes,
    string_filter_between_bytes, string_filter_bytes,
};
use crate::params::{HookParam, HookType};

pub const MINORI1_SIG: &str = "84 C0 0F 85 ?? ?? ?? ?? 68 ?? ?? ?? ?? 33 FF";

pub const ALT_ADDR_OFFSET: usize = 8;

pub const MINORI2_SIG: &str =
    "80 38 00 0F 84 ?? ?? ?? ?? B8 20 03 00 00 89 44 24 10 89 44 24 14 8B 47 20";

pub const MINORI_SCENARIO_SIG: &str = "8B C6 57 03 CB 51 50";

pub fn minori_jap_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"\\a");
    string_filter_bytes(buffer, b"\\v");
    string_filter_bytes(buffer, b"\\N");
    if buffer.as_bytes().contains(&b'{') {
        string_filter_between_bytes(buffer, b"{", b"}");
    }
}

pub fn minori_eng_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    buffer.set_shiftjis(false);
    string_char_replacer_bytes(buffer, b"\\n", b' ');
    string_filter_bytes(buffer, b"\\a");
    string_filter_bytes(buffer, b"\\v");
    char_replacer_bytes(buffer, 0xC4, b'-');
    char_replacer_bytes(buffer, 0x93, b'"');
    char_replacer_bytes(buffer, 0x94, b'"');
    char_replacer_bytes(buffer, 0x92, b'\'');
    string_char_replacer_bytes(buffer, b"\\I", b'\'');
    string_char_replacer_bytes(buffer, b"\\P", b'\'');
}

pub fn minori2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_char_replacer_bytes(buffer, b"\\n", b' ');
    if buffer.as_bytes().contains(&b'{') {
        string_filter_between_bytes(buffer, b"{", b"}");
    }
}

fn trim_minori_line(line: &[u8]) -> (usize, usize) {
    let line = crate::stringutils::mask_shiftjis_trail_bytes(line);
    let is_alpha = |b: u8| b.is_ascii_alphabetic();
    let mut start = 0usize;
    let mut end = line.len();

    while start < end && (line[start] == b'#' || line[start] == b'@') {
        start += 1;
    }

    while start + 1 < end && line[start] == b'\\' && is_alpha(line[start + 1]) {
        start += 2;
    }

    while end >= start + 2 && line[end - 2] == b'\\' && is_alpha(line[end - 1]) {
        end -= 2;
    }
    (start, end)
}

const TEXT_UNION_INLINE_CAPACITY: usize = 16;
const TEXT_UNION_SIZE_OFFSET: usize = 0x10;

fn text_union_capacity_offset() -> usize {
    TEXT_UNION_SIZE_OFFSET + std::mem::size_of::<usize>()
}

fn read_text_union(arg: usize) -> Option<Vec<u8>> {
    let size_address = arg.checked_add(TEXT_UNION_SIZE_OFFSET)?;
    let capacity_address = arg.checked_add(text_union_capacity_offset())?;
    let size = crate::engine::safe_read::usize(size_address)?;
    let capacity = crate::engine::safe_read::usize(capacity_address)?;
    if size == 0 || size > capacity || size > crate::protocol::TEXT_BUFFER_SIZE {
        return None;
    }
    let text_ptr = if capacity < TEXT_UNION_INLINE_CAPACITY {
        arg
    } else {
        crate::engine::safe_read::usize(arg)?
    };
    if text_ptr == 0 {
        return None;
    }
    let terminator = text_ptr.checked_add(size)?;
    let text = crate::engine::safe_read::bytes(text_ptr, size)?;
    (crate::engine::safe_read::u8(terminator) == Some(0) && !text.contains(&0)).then_some(text)
}

fn rebuild_minori_text(original: &[u8], translated: &[u8]) -> Option<Vec<u8>> {
    let (start, end) = trim_minori_line(original);
    if end <= start {
        return None;
    }
    let suffix_len = original.len().saturating_sub(end);
    let total = start
        .checked_add(translated.len())?
        .checked_add(suffix_len)?;
    let mut result = Vec::with_capacity(total);
    result.extend_from_slice(&original[..start]);
    result.extend_from_slice(translated);
    result.extend_from_slice(&original[end..]);
    Some(result)
}

fn write_usize(slot: &mut [u8], value: usize) {
    slot.copy_from_slice(&value.to_ne_bytes());
}

fn build_text_union_object(rebuilt: &[u8], text_pointer: usize) -> Option<Vec<u8>> {
    let pointer_size = std::mem::size_of::<usize>();
    let capacity_offset = text_union_capacity_offset();
    let object_size = capacity_offset.checked_add(pointer_size)?;
    let mut object = vec![0u8; object_size];
    if rebuilt.len() < TEXT_UNION_INLINE_CAPACITY {
        object[..rebuilt.len()].copy_from_slice(rebuilt);
    } else {
        if text_pointer == 0 {
            return None;
        }
        write_usize(&mut object[..pointer_size], text_pointer);
    }
    write_usize(
        &mut object[TEXT_UNION_SIZE_OFFSET..TEXT_UNION_SIZE_OFFSET + pointer_size],
        rebuilt.len(),
    );
    write_usize(
        &mut object[capacity_offset..capacity_offset + pointer_size],
        rebuilt.len(),
    );
    Some(object)
}

fn leak_minori_text(text: Box<[u8]>) -> usize {
    let leaked: &'static mut [u8] = Box::leak(text);
    leaked.as_ptr() as usize
}

pub(crate) fn minori_embed(context: &HookContext, translated: &[u8]) -> Option<EmbedWrite> {
    let slot_address = context.stack_slot_address(0)?;
    let arg = crate::engine::safe_read::usize(slot_address)?;
    let original = read_text_union(arg)?;
    let rebuilt = rebuild_minori_text(&original, translated)?;
    let text_pointer = if rebuilt.len() < TEXT_UNION_INLINE_CAPACITY {
        0
    } else {
        let mut text = vec![0u8; rebuilt.len().checked_add(1)?].into_boxed_slice();
        text[..rebuilt.len()].copy_from_slice(&rebuilt);
        leak_minori_text(text)
    };
    let buffer = build_text_union_object(&rebuilt, text_pointer)?;
    Some(EmbedWrite::memory(slot_address, buffer))
}

pub(crate) fn minori_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    minori_embed(context, translated)
}

impl HookConfig {
    pub fn minori1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Minori1",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage: 932 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(minori_jap_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn minori1_eng() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Minori1eng",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(minori_eng_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn minori2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Minori2",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(minori2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn minori_embed() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedMinori",
            hook_type: HookType::EMBED_ABLE
                | HookType::USING_STRING
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(minori_embed_filter),
            text_fun: Some(minori_scenario_text_fun),
            line_separator: &[],
        }
    }
}

fn minori_embed_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.as_bytes().contains(&b'{') {
        string_filter_between_bytes(buffer, b"{", b"}");
    }
}

pub fn minori_scenario_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(arg) = (unsafe { context.read_stack_slot(0) }) else {
        return;
    };

    if arg == 0 {
        return;
    }
    let Some(view) = read_text_union(arg) else {
        return;
    };
    if all_ascii_bytes(&view) {
        return;
    }
    let (start, end) = trim_minori_line(&view);
    if end <= start {
        return;
    }
    buffer.assign_bytes(&view[start..end]);
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MinoriAdapter;

impl MinoriAdapter {
    pub const fn name(self) -> &'static str {
        "Minori"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("*.paz")
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("*.paz").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat1 = BytePattern::must_parse(MINORI1_SIG);
        let pat2 = BytePattern::must_parse(MINORI2_SIG);
        let pat_scenario = BytePattern::must_parse(MINORI_SCENARIO_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat1.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::minori1(),
                    });
                    if let Some(alt_addr) = addr.checked_add(ALT_ADDR_OFFSET) {
                        candidates.push(HookCandidate {
                            address: alt_addr,
                            config: HookConfig::minori1_eng(),
                        });
                    }
                }
            }

            for offset in pat2.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::minori2(),
                    });
                }
            }

            for offset in pat_scenario.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };

                let Some(fn_addr) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                if scenario_classify_callsites(range, fn_addr, &mut candidates) {
                    break;
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

fn scenario_classify_callsites(
    range: &super::ScanRange,
    fn_addr: usize,
    candidates: &mut Vec<HookCandidate>,
) -> bool {
    let bytes = &range.bytes;
    let read_dword = |idx: usize| -> Option<u32> {
        let window = bytes.get(idx..idx + 4)?;
        Some(u32::from_le_bytes(window.try_into().expect("4-byte dword")))
    };
    let mut found = false;
    let mut i = super::scan::MEMORY_PADDING_OFFSET;
    while i + 5 <= bytes.len() {
        if bytes[i] != 0xe8 {
            i += 1;
            continue;
        }
        let Some(rel) = read_dword(i + 1) else {
            i += 1;
            continue;
        };

        let target = (range.base.wrapping_add(i))
            .wrapping_add(5)
            .wrapping_add(rel as usize) as u32 as usize;
        if target != fn_addr {
            i += 1;
            continue;
        }

        match read_dword(i + 5) {
            Some(0x56184d8b) => role_hit(candidates, fn_addr, &mut found),
            Some(0x01fc45c6) if read_dword(i.wrapping_sub(4)) == Some(0x00D845C6) => {
                role_hit(candidates, fn_addr, &mut found);
            }
            _ => {}
        }
        i += 1;
    }
    found
}

fn role_hit(candidates: &mut Vec<HookCandidate>, fn_addr: usize, found: &mut bool) {
    if !*found {
        candidates.push(HookCandidate {
            address: fn_addr,
            config: HookConfig::minori_embed(),
        });
        *found = true;
    }
}

super::impl_engine_adapter!(MinoriAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/minori.rs"]
mod tests;
