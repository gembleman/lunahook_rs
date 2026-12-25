use super::check::{CheckBy, FileEvidence, check, check_file_any};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::{
    find_enclosing_aligned_function, find_lea_addr_all_in_range, reverse_find_in_range_aligned,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use std::collections::BTreeMap;
use std::sync::Mutex;

const XX: u8 = 0x11;

const SHAPED_TEXT_ADD_STRING: &[u8] = b"_shaped_text_add_string\0";

const GODOT4_TEXT_SERVER_ANCHOR: &[u8] = b"TextServerAdvanced::_shaped_text_add_string";

const GODOT4_FUNCTION_SEARCH: usize = 0x1000;

const PUSH_R15_R12: [u8; 8] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54];

const CHECK_CODEC_U16: [u8; 9] = [0x8b, 0x40, 0xfc, 0x83, 0xf8, 0x01, 0x83, 0xd0, 0xff];

const CHECK_CODEC_U32: [u8; 10] = [0x48, 0x8b, 0x40, 0xf8, 0x83, 0xf8, 0x01, 0x83, 0xd0, 0xff];

const GODOT_X64_SIGNATURE: [u8; 12] = [
    0x8b, 0x40, 0xfc, 0x83, 0xf8, 0x01, 0x83, 0xd0, 0xff, 0x41, 0x39, 0xc6,
];

const GODOT2_SIGNATURE: [u8; 28] = [
    0x48, 0x8b, 0x94, 0x24, XX, XX, XX, XX, 0x4c, 0x89, 0xe1, 0xe8, XX, XX, XX, XX, 0x49, 0x8b,
    0x06, 0x48, 0x85, 0xc0, 0x0f, 0x85, XX, XX, XX, XX,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("Godot signature is a non-empty pattern")
}

pub fn godot_x64_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    {
        if context.rax < 4 {
            return;
        }
        let Some(len) =
            crate::engine::safe_read::u32(context.rax.wrapping_sub(4)).map(|value| value as i32)
        else {
            return;
        };
        if len < 0 {
            return;
        }
        let len = len as usize;
        let scanned = crate::engine::safe_read::wide_string(context.rax, 16 * 1024).len();
        if len != scanned {
            return;
        }
        let Some(bytes) = crate::engine::safe_read::bytes(context.rax, len * 2) else {
            return;
        };
        buffer.assign_bytes(&bytes);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, _hp, buffer, _split);
    }
}

fn godot4_sanitize(units: &[u32]) -> Vec<u32> {
    units
        .iter()
        .copied()
        .filter(|&c| {
            !matches!(c, 0x200B..=0x200F | 0x2060..=0x2064 | 0xFEFF | 0x2028 | 0x2029) && c >= 0x20
        })
        .collect()
}

type Godot4Last = Mutex<BTreeMap<usize, Vec<u32>>>;

static GODOT4_LAST: Godot4Last = Mutex::new(BTreeMap::new());

fn godot4_accept(last_by_retaddr: &Godot4Last, retaddr: usize, text: &[u32]) -> bool {
    let mut map = last_by_retaddr.lock().expect("godot4 last mutex");
    let last = map.entry(retaddr).or_default();
    if last.starts_with(text) {
        return false;
    }
    *last = text.to_vec();
    true
}

fn godot4_emit(
    last_by_retaddr: &Godot4Last,
    retaddr: usize,
    units: &[u32],
    buffer: &mut FilterBuffer,
) {
    let text = godot4_sanitize(units);
    if text.is_empty() || !godot4_accept(last_by_retaddr, retaddr, &text) {
        return;
    }
    let bytes: Vec<u8> = text.iter().flat_map(|c| c.to_le_bytes()).collect();
    buffer.assign_bytes(&bytes);
}

#[cfg(target_arch = "x86_64")]
fn godot4_read_input(context: &HookContext) -> Option<(usize, Vec<u32>)> {
    let text = crate::engine::safe_read::usize(context.r8)?;
    const LENGTH_PREFIX_SIZE: usize = 8;
    if text < LENGTH_PREFIX_SIZE {
        return None;
    }
    let len = crate::engine::safe_read::usize(text - LENGTH_PREFIX_SIZE)?;
    if len == 0 || len > crate::protocol::TEXT_BUFFER_SIZE / 4 {
        return None;
    }
    let bytes = crate::engine::safe_read::bytes(text, len * 4)?;
    let units = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    Some((retaddr, units))
}

#[cfg(not(target_arch = "x86_64"))]
fn godot4_read_input(_context: &HookContext) -> Option<(usize, Vec<u32>)> {
    None
}

pub fn godot4_string_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    if let Some((retaddr, units)) = godot4_read_input(context) {
        godot4_emit(&GODOT4_LAST, retaddr, &units, buffer);
    }
}

impl HookConfig {
    const fn godot4_text_server() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "TextServerAdvanced::_shaped_text_add_string",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF32)
                .union(HookType::FULL_STRING)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::R8),
                SourceEncoding::Utf32,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(godot4_string_text_fun),
            line_separator: &[],
        }
    }

    const fn godot_x64() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "RichTextLabel_add_text",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rax),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(godot_x64_text_fun),
            line_separator: &[],
        }
    }

    const fn godot2() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Godot2_x64",
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF16),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rcx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    const fn shaped_text_add_string(codec: SourceEncoding) -> Self {
        Self {
            architecture: Architecture::X64,
            name: "_shaped_text_add_string",
            hook_type: HookType::USING_STRING
                .union(HookType::FULL_STRING)
                .union(HookType::DATA_INDIRECT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::R8),
                codec,
                Indirection::Indirect { index: 0 },
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GodotAdapter;

impl GodotAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "RichTextLabel_add_text"
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(godot_custom_check)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let mut candidates = Vec::new();
        for part in [
            self.discover_godot_x64(input),
            self.discover_godot2(input),
            self.discover_godot4_text_server(input),
            self.discover_shaped_text_add_string(input),
        ] {
            if let DiscoveryResult::Found(mut found) = part {
                candidates.append(&mut found);
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }

    fn discover_godot_x64(self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(&GODOT_X64_SIGNATURE);
        for range in executable_ranges(input) {
            let window = rel_addr_window(range);
            for offset in signature.scan(&range.bytes[..window]) {
                let Some(address) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::godot_x64(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_godot2(self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(&GODOT2_SIGNATURE);
        for range in executable_ranges(input) {
            let window = rel_addr_window(range);
            for offset in signature.scan(&range.bytes[..window]) {
                let Some(address) = range.base.checked_add(offset) else {
                    continue;
                };
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::godot2(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_godot4_text_server(self, input: &dyn ScanInput) -> DiscoveryResult {
        let anchor = pattern(GODOT4_TEXT_SERVER_ANCHOR);
        let Some(string_addr) = input.ranges().iter().find_map(|range| {
            let offset = anchor.find(&range.bytes)?;
            range.base.checked_add(offset)
        }) else {
            return DiscoveryResult::NoMatch;
        };
        for range in executable_ranges(input) {
            let end = range.base + range.bytes.len();
            let leas = find_lea_addr_all_in_range(range, string_addr, range.base, end);
            let Some(&lea) = leas.first() else {
                continue;
            };
            return match find_enclosing_aligned_function(range, lea, GODOT4_FUNCTION_SEARCH) {
                Some(address) => DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::godot4_text_server(),
                }]),
                None => DiscoveryResult::NoMatch,
            };
        }
        DiscoveryResult::NoMatch
    }

    fn discover_shaped_text_add_string(self, input: &dyn ScanInput) -> DiscoveryResult {
        let string_pattern = pattern(SHAPED_TEXT_ADD_STRING);
        let Some(string_addr) = input.ranges().iter().find_map(|range| {
            let offset = string_pattern.find(&range.bytes)?;
            range.base.checked_add(offset)
        }) else {
            return DiscoveryResult::NoMatch;
        };
        let prologue = pattern(&PUSH_R15_R12);
        let check_u16 = pattern(&CHECK_CODEC_U16);
        let check_u32 = pattern(&CHECK_CODEC_U32);
        for range in executable_ranges(input) {
            let Some(push_addr) = super::scan::find_push_imm32_in_range(
                range,
                string_addr,
                range.base,
                range.base + range.bytes.len(),
            ) else {
                continue;
            };
            let Some(prologue_addr) =
                reverse_find_in_range_aligned(&prologue, range, push_addr, 0x200, 0, true)
            else {
                continue;
            };

            let codec = detect_codec(range, prologue_addr, &check_u16, &check_u32);
            let Some(codec) = codec else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: prologue_addr,
                config: HookConfig::shaped_text_add_string(codec),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

fn rel_addr_window(range: &ScanRange) -> usize {
    range.bytes.len().min(X64_MAX_REL_ADDR)
}

fn detect_codec(
    range: &ScanRange,
    from: usize,
    check_u16: &BytePattern,
    check_u32: &BytePattern,
) -> Option<SourceEncoding> {
    let start_idx = from.checked_sub(range.base)?;
    let window = &range.bytes[start_idx..start_idx.saturating_add(0x1000).min(range.bytes.len())];
    if check_u16.find(window).is_some() {
        Some(SourceEncoding::Utf16)
    } else if check_u32.find(window).is_some() {
        Some(SourceEncoding::Utf32)
    } else {
        None
    }
}

fn godot_custom_check(input: &dyn DetectionInput) -> bool {
    check_file_any(input, &[FileEvidence::parse("*.pck")])
        || super::check::resource_contains(input, "Godot Engine")
}

super::impl_engine_adapter!(GodotAdapter);

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}
#[cfg(test)]
#[path = "../../tests/unit/engine/godot.rs"]
mod tests;
