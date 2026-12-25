use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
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
use crate::stringutils::{re_sub_utf16, str_replace_utf16};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{LazyLock, Mutex};

const XX: u8 = 0x11;

const LUCASYSTEM_SIGNATURE: [u8; 13] = [
    0xba, 0x3f, 0xff, 0x00, 0x00, XX, 0x8b, XX, 0xe8, XX, XX, XX, 0x00,
];

const CC_CC: [u8; 2] = [0xcc, 0xcc];

const PUSH_PROLOGUE: [u8; 16] = [
    0x48, 0x89, XX, XX, XX, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("lucasystem signature is a non-empty pattern")
}

pub fn ig64_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    let collapsed = re_sub_utf16(&units, r"\$\[(.*?)\$/(.*?)\$\]", "$1");
    let named = re_sub_utf16(&collapsed, "@(.*?)@", "【${1}】");
    let open: Vec<u16> = "\u{275d}".encode_utf16().collect();
    let close: Vec<u16> = "\u{275e}".encode_utf16().collect();
    let quote: Vec<u16> = "\"".encode_utf16().collect();
    let replaced = str_replace_utf16(&named, &open, &quote);
    let replaced = str_replace_utf16(&replaced, &close, &quote);
    buffer.assign_utf16(&replaced);
}

static LANG_SPLIT_OFFSETS: LazyLock<Mutex<BTreeMap<usize, i32>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

const LANGSPLIT_WINDOW: usize = 0x500;

const LANGSPLIT_LATER_CMP_IMM: u8 = 0x03;

const LANGSPLIT_EARLIER_CMP_IMM: u8 = 0x02;

pub fn find_langsplit(range: &ScanRange, addr: usize) -> i32 {
    let Some(start) = addr.checked_sub(range.base) else {
        return 0;
    };
    let end = start
        .saturating_add(LANGSPLIT_WINDOW)
        .min(range.bytes.len());
    let Some(window) = range.bytes.get(start..end) else {
        return 0;
    };
    let mut langsplit = [0x83, 0xb8, XX, XX, 0x00, 0x00, LANGSPLIT_LATER_CMP_IMM];
    let Some(first) = pattern(&langsplit).find(window) else {
        return 0;
    };
    let disp: [u8; 4] = window[first + 2..first + 6]
        .try_into()
        .expect("패턴이 4바이트 disp를 덮는다");
    langsplit[2..6].copy_from_slice(&disp);
    langsplit[6] = LANGSPLIT_EARLIER_CMP_IMM;
    if pattern(&langsplit).find(&window[..first]).is_none() {
        return 0;
    }
    i32::from_le_bytes(disp)
}

#[cfg(target_arch = "x86_64")]
pub fn ig64_text_fun(
    context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let units =
        crate::engine::safe_read::wide_string(context.rdx, crate::protocol::TEXT_BUFFER_SIZE / 2);
    buffer.assign_utf16(&units);
    let offset = LANG_SPLIT_OFFSETS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&hp.address)
        .copied();
    if let Some(offset) = offset {
        let address = context.rcx.wrapping_add(offset as isize as usize);
        if let Some(value) = crate::engine::safe_read::u32(address) {
            *split = Some(value as i32 as isize as usize);
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn ig64_text_fun(
    _context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
}

impl HookConfig {
    const fn lucasystem() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "LucaSystem",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW)
                .union(HookType::FULL_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(ig64_filter),
            text_fun: Some(ig64_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LucasystemAdapter;

impl LucasystemAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "LucaSystem"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("files/*.PAK")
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
        let signature = pattern(&LUCASYSTEM_SIGNATURE);
        let cc_cc = pattern(&CC_CC);
        let push = pattern(&PUSH_PROLOGUE);
        let mut collect: BTreeSet<usize> = BTreeSet::new();
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };

                let Some(&check) = range.bytes.get(offset + 11) else {
                    continue;
                };
                if check != 0x00 && check != 0x01 {
                    continue;
                }

                let addr1 = reverse_find_in_range(&cc_cc, range, match_address, 0x10000);
                let addr2 = reverse_find_in_range(&push, range, match_address, 0x10000);

                let address = match (addr1, addr2) {
                    (Some(cc), Some(push)) => {
                        if cc >= push {
                            cc + 2
                        } else {
                            push
                        }
                    }
                    (Some(cc), None) => cc + 2,
                    (None, Some(push)) => push,
                    (None, None) => continue,
                };
                collect.insert(address);
                let langsplit = find_langsplit(range, address);
                let mut offsets = LANG_SPLIT_OFFSETS.lock().unwrap_or_else(|e| e.into_inner());
                if langsplit != 0 {
                    offsets.insert(address, langsplit);
                } else {
                    offsets.remove(&address);
                }
            }
        }
        if collect.is_empty() {
            DiscoveryResult::NoMatch
        } else {
            DiscoveryResult::Found(
                collect
                    .into_iter()
                    .map(|address| HookCandidate {
                        address,
                        config: HookConfig::lucasystem(),
                    })
                    .collect(),
            )
        }
    }
}

super::impl_engine_adapter!(LucasystemAdapter, certain);

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}
#[cfg(test)]
#[path = "../../tests/unit/engine/lucasystem.rs"]
mod tests;
