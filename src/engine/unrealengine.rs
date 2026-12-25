use super::check::{CheckBy, check, resource_contains};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X64StackSlot,
};
use super::scan::reverse_find_in_range_aligned;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange, config::first_success,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_utf16_bytes};
use crate::params::{HookParam, HookType};
use crate::protocol::TEXT_BUFFER_SIZE;
use crate::stringutils::{re_sub_utf16, start_with_utf16};
use std::sync::Mutex;

const XX: u8 = 0x11;

const ENTERGRAM_SIGNATURE: &[u8] = &[
    0x48, 0x8B, 0x43, 0x38, 0x48, 0x8D, 0x7C, 0x24, 0x30, 0x48, 0x8B, 0x74, 0x24, 0x20, 0x48, 0x85,
    0xC0, 0x48, 0x8B, 0xCD, 0x48, 0x89, 0x6C, 0x24, 0x40, 0x48, 0x0F, 0x45, 0xF8,
];

const UE5_SIGNATURE: &[u8] = &[
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57,
    0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0x59, 0x10, 0x45, 0x33, 0xF6, 0x4C,
    0x8B, 0xFA, 0x48, 0x8B, 0xF1, 0x48, 0x85, 0xDB, 0x74, XX, 0x8B, 0x43, 0x08, 0x85, 0xC0, 0x74,
    XX, 0x8D, 0x48, 0x01, 0xF0, 0x0F, 0xB1, 0x4B, 0x08, 0x74, XX, 0x85, 0xc0, 0x75, XX, 0x33, 0xdb,
    0x49, 0x8b, 0x06, 0xb9, 0x40, 0x00, 0x00, 0x00,
];

const XXX_SIGNATURE: &[u8] = &[
    0x42, 0x0f, 0xb7, 0x34, 0x79, 0xff, 0xc2, 0x44, 0x8b, 0x44, 0x24, XX, 0x8b, 0xc6, 0x41, 0xff,
    0xc0, 0x89, 0x54, 0x24, XX, 0x25, 0x00, 0xfc, 0xff, 0xff, 0x44, 0x89, 0x44, 0x24, XX, 0x49,
    0xff, 0xc7, 0x3d, 0x00, 0xd8, 0x00, 0x00, 0x75, XX, 0x4c, 0x63, 0x4c, 0x24, 0x2c, 0x4d, 0x3b,
    0xf9, 0x74, 0x2f, 0x42, 0x0f, 0xb7, 0x0c, 0x79, 0x8b, 0xc1, 0x25, 0x00, 0xfc, 0xff, 0xff, 0x3d,
    0x00, 0xdc, 0x00, 0x00, 0x75, XX, 0x81, 0xc6, 0x09, 0x28, 0xff, 0xff,
];

const XXX_START: &[u8] = &[
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x48, 0x89, 0x74, 0x24, 0x20,
];

const UE42_1_SIGNATURE: &[u8] = &[
    0x4a, 0x8d, 0x14, 0x65, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8b, 0xc8, 0x4b, 0x8d, 0x1c, 0x36, 0x49,
    0x03, 0xd5, 0x4c, 0x8b, 0xc3, 0x48, 0x8b, 0xf8, 0xe8, XX, XX, XX, XX, 0x33, 0xc0,
];

const UE42_1_START: &[u8] = &[0x40, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57];

const UE42_2_SIGNATURE: &[u8] = &[
    0x0f, 0xbe, 0x44, 0x24, 0x40, 0x85, 0xc0, 0x74, 0x34, 0x8b, 0x44, 0x24, 0x3c, 0x83, 0xe0, 0xfc,
    0x3d, 0x0c, 0x20, 0x00, 0x00, 0x74, 0x1c, 0x8b, 0x44, 0x24, 0x3c, 0x2d, 0x2a, 0x20, 0x00, 0x00,
    0x83, 0xf8, 0x05, 0x72, 0x0e, 0x8b, 0x44, 0x24, 0x3c, 0x2d, 0x66, 0x20, 0x00, 0x00, 0x83, 0xf8,
    0x04, 0x73, 0x0a,
];

const UE42_2_START: &[u8] = &[
    0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x81, 0xec, XX, XX, XX, XX,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("UnrealEngine signature is non-empty")
}

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}

pub fn entergram_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    let units = re_sub_utf16(&units, r"\|(.*?)\u{300A}(.*?)\u{300B}", "$1");
    let units = re_sub_utf16(&units, "\u{3000}|\n", "");
    buffer.assign_utf16(&units);
}

static UE5_LAST: Mutex<Vec<u16>> = Mutex::new(Vec::new());

pub fn ue5_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_utf16();
    let Ok(mut last) = UE5_LAST.lock() else {
        return;
    };
    if start_with_utf16(&s, &last) {
        buffer.assign_utf16(&s[last.len()..]);
    }
    *last = s.into_owned();
}

pub fn unrealengine_ascii_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if all_ascii_utf16_bytes(buffer.as_bytes()) {
        buffer.clear();
    }
}

static UE_FILTER_0: Mutex<(usize, Vec<u16>)> = Mutex::new((0, Vec::new()));
static UE_FILTER_1: Mutex<(usize, Vec<u16>)> = Mutex::new((0, Vec::new()));

pub fn ue_filter_0(buffer: &mut FilterBuffer, _hp: &HookParam) {
    ue_filter_impl(buffer, &UE_FILTER_0);
}

pub fn ue_filter_1(buffer: &mut FilterBuffer, _hp: &HookParam) {
    ue_filter_impl(buffer, &UE_FILTER_1);
}

fn ue_filter_impl(buffer: &mut FilterBuffer, state: &Mutex<(usize, Vec<u16>)>) {
    let Ok(mut guard) = state.lock() else {
        return;
    };
    let (idx, last) = &mut *guard;
    let this = buffer.as_utf16();
    if *idx % 2 == 0 {
        buffer.clear();
        *idx += 1;
        return;
    }
    *idx += 1;
    if start_with_utf16(&this, last) {
        buffer.assign_utf16(&this[last.len()..]);
        *last = this.into_owned();
    } else if this.len() == last.len() + 1 {
        buffer.clear();
    } else {
        *last = this.into_owned();
    }
}

#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
pub fn unrealengine4_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    let a1 = context.rcx;
    #[cfg(target_arch = "x86")]
    let a1 = 0usize;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let a1 = 0usize;
    if a1 == 0 {
        return;
    }

    let Some(slot) = crate::engine::safe_read::usize(a1.wrapping_add(16)) else {
        return;
    };
    let Some(units) = read_pwstr_units(slot) else {
        return;
    };
    buffer.assign_utf16(&units);
}

fn read_pwstr_units(ptr: usize) -> Option<Vec<u16>> {
    if ptr == 0 {
        return None;
    }
    let max = TEXT_BUFFER_SIZE / 2;
    let units = crate::engine::safe_read::wide_string(ptr, max);
    (units.len() < max).then_some(units)
}

impl HookConfig {
    pub fn unreal_entergram() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "UnrealEngine",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rsi),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(entergram_filter),
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    pub fn unreal_ue5() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "UnrealEngine5",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X64(X64StackSlot(5))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(ue5_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn unreal_xxx() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "UnrealEngine",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::USING_SPLIT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rsi),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Rsi),
                indirect: None,
            }),
            filter: Some(unrealengine_ascii_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn unreal_ue42_1() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "UnrealEngine4",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(ue_filter_0),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn unreal_ue42_2() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "UnrealEngine4",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(ue_filter_1),
            text_fun: Some(unrealengine4_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UnrealEngineAdapter;

impl UnrealEngineAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "UnrealEngine"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(|input| {
            [
                "Copyright Epic Games",
                "UnrealEngine",
                "++UE5+Release",
                "++UE4+Release",
                "UE5-CL-0",
            ]
            .iter()
            .any(|text| resource_contains(input, text))
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn detected(self, input: &dyn DetectionInput) -> bool {
        self.detect(input) == DetectionResult::Match
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);

        let left = first_success([
            Box::new(move || self.discover_entergram(input))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || self.discover_ue5(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ]);
        let mut candidates = left.candidates().to_vec();
        candidates.extend(self.discover_xxx(input).candidates());
        if !candidates.is_empty() {
            return DiscoveryResult::Found(candidates);
        }

        let mut ue42 = self.discover_ue42_1(input).candidates().to_vec();
        ue42.extend(self.discover_ue42_2(input).candidates());
        DiscoveryResult::from_candidates(ue42)
    }

    fn discover_entergram(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(ENTERGRAM_SIGNATURE);
        for range in executable_ranges(input) {
            let Some(offset) = signature.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            if let Some(address) = addr.checked_add(14) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address,
                    config: HookConfig::unreal_entergram(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_ue5(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(UE5_SIGNATURE);
        for range in executable_ranges(input) {
            if let Some(offset) = signature.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + offset,
                    config: HookConfig::unreal_ue5(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_xxx(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(XXX_SIGNATURE);
        let start = pattern(XXX_START);
        for range in executable_ranges(input) {
            let Some(offset) = signature.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            if let Some(func) = reverse_find_in_range_aligned(&start, range, addr, 0x200, 0, true) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: func,
                    config: HookConfig::unreal_xxx(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_ue42_1(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(UE42_1_SIGNATURE);
        let start = pattern(UE42_1_START);
        for range in executable_ranges(input) {
            let Some(offset) = signature.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            if let Some(func) = reverse_find_in_range_aligned(&start, range, addr, 0x100, 0, true) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: func,
                    config: HookConfig::unreal_ue42_1(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_ue42_2(&self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(UE42_2_SIGNATURE);
        let start = pattern(UE42_2_START);
        for range in executable_ranges(input) {
            let Some(offset) = signature.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            if let Some(func) = reverse_find_in_range_aligned(&start, range, addr, 0x400, 0, true) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: func,
                    config: HookConfig::unreal_ue42_2(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(UnrealEngineAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/unrealengine.rs"]
mod tests;
