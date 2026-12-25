use super::check::{CheckBy, FileEvidence, check, check_file_all, check_file_any};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, StackSlot, X64StackSlot, resolve_scan_match,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function_strict, reverse_find_in_range,
    reverse_find_in_range_aligned,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_utf16, string_replacer_utf16};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_utf16;
#[cfg(target_arch = "x86_64")]
use crate::stringutils::{end_with_utf16, start_with_utf16};

const XX: u8 = 0x11;

const LIGHTVN_1_SIGNATURE: [u8; 82] = [
    0x90, XX, XX, XX, XX, XX, XX, XX, XX, 0x48, 0x8b, 0xce, 0xe8, XX, XX, XX, XX, 0x90, 0x48, 0x8b,
    XX, XX, 0x48, 0x83, 0xfa, 0x08, 0x72, 0x36, 0x48, 0x8d, 0x14, 0x55, 0x02, 0x00, 0x00, 0x00,
    0x48, 0x8b, XX, XX, 0x48, 0x8b, 0xc1, 0x48, 0x81, 0xfa, 0x00, 0x10, 0x00, 0x00, 0x72, 0x19,
    0x48, 0x83, 0xc2, 0x27, 0x48, 0x8b, XX, XX, 0x48, 0x2b, 0xc1, 0x48, 0x83, 0xc0, 0xf8, 0x48,
    0x83, 0xf8, 0x1f, 0x0f, 0x87, XX, XX, XX, XX, 0xe8, XX, XX, XX, XX,
];

const CC_CC_CC_CC: [u8; 4] = [0xcc, 0xcc, 0xcc, 0xcc];

const LIGHTVN_2_SIGNATURE: [u8; 25] = [
    0x48, XX, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x48, 0x3b, 0xc3, 0x76, XX, 0x48, XX,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

const LIGHTVN_PARSE_SIGNATURE: [u8; 21] = [
    0x4c, 0x8b, 0x47, 0x10, 0x48, 0x83, 0x7f, 0x18, 0x08, 0x72, 0x03, 0x48, 0x8b, 0x3f, 0x48, 0x8b,
    0xd7, 0x48, 0x8b, 0xcb, 0xe8,
];

const XREF_CHECK_STRINGS: [&[u16]; 2] = [
    &[
        'b' as u16, 'a' as u16, 'c' as u16, 'k' as u16, 'l' as u16, 'o' as u16, 'g' as u16,
        ' ' as u16, 'v' as u16, 'o' as u16, 'i' as u16, 'c' as u16, 'e' as u16, ' ' as u16,
        'a' as u16, 'l' as u16, 'r' as u16, 'e' as u16, 'a' as u16, 'd' as u16, 'y' as u16,
        ' ' as u16, 'e' as u16, 'x' as u16, 'i' as u16, 's' as u16, 't' as u16, 's' as u16,
        ' ' as u16, 'a' as u16, 't' as u16, ' ' as u16, 'l' as u16, 'i' as u16, 'n' as u16,
        'e' as u16, ':' as u16, ' ' as u16, '{' as u16, '}' as u16,
    ],
    &[
        'a' as u16, 't' as u16, 't' as u16, 'e' as u16, 'm' as u16, 'p' as u16, 't' as u16,
        'i' as u16, 'n' as u16, 'g' as u16, ' ' as u16, 't' as u16, 'o' as u16, ' ' as u16,
        'l' as u16, 'o' as u16, 'g' as u16, ' ' as u16, 't' as u16, 'o' as u16, ' ' as u16,
        'b' as u16, 'a' as u16, 'c' as u16, 'k' as u16, 'l' as u16, 'o' as u16, 'g' as u16,
        ' ' as u16, 'w' as u16, 'h' as u16, 'e' as u16, 'n' as u16, ' ' as u16, 'b' as u16,
        'a' as u16, 'c' as u16, 'k' as u16, 'l' as u16, 'o' as u16, 'g' as u16, ' ' as u16,
        's' as u16, 'h' as u16, 'o' as u16, 'w' as u16, 'i' as u16, 'n' as u16, 'g' as u16,
    ],
];

const LEA_PREFIX: [u8; 3] = [0x48, 0x8d, XX];

const PROLOGUE_5541: [u8; 9] = [0x55, 0x41, XX, 0x41, XX, 0x41, XX, 0x41, XX];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("LightVN signature is a non-empty pattern")
}

pub fn lightvn_commonfilter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    let dashes = re_sub_utf16(&units, r"-{2,}", "");
    let ruby = re_sub_utf16(&dashes, r"\[(.*?)\]<(.*?)>", "$1");
    let mut filtered = FilterBuffer::from_utf16(&ruby);
    string_replacer_utf16(&mut filtered, &['\n' as u16], &[]);
    string_replacer_utf16(&mut filtered, &['\\' as u16, 'n' as u16], &[]);
    *buffer = filtered;
}

#[cfg(target_arch = "x86_64")]
fn read_text_union(ptr: usize) -> Vec<u16> {
    if ptr == 0 {
        return Vec::new();
    }
    let Some(capacity) = crate::engine::safe_read::u64(ptr.wrapping_add(0x18)) else {
        return Vec::new();
    };
    let Some(size) = crate::engine::safe_read::u64(ptr.wrapping_add(0x10)) else {
        return Vec::new();
    };
    let capacity = capacity as usize;
    let size = size as usize;
    let text_ptr = if capacity < 8 {
        ptr
    } else {
        let Some(text_ptr) = crate::engine::safe_read::usize(ptr) else {
            return Vec::new();
        };
        text_ptr
    };
    if text_ptr == 0 {
        return Vec::new();
    }
    crate::engine::safe_read::wide_string(text_ptr, size)
}

pub fn lightvn_parse_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    {
        let units = read_text_union(context.rdx);
        let newline_escape = ['\\' as u16, 'n' as u16];
        if start_with_utf16(&units, &newline_escape) && end_with_utf16(&units, &newline_escape) {
            *split = Some(1);
        }
        buffer.assign_utf16(&units);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, _hp, buffer, split);
    }
}

pub fn lightvn_xref_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    {
        let units = read_text_union(context.rdx);
        buffer.assign_utf16(&units);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, _hp, buffer, _split);
    }
}

impl HookConfig {
    const fn lightvn_1() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "LightVN",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::DATA_INDIRECT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rcx),
                SourceEncoding::Utf16,
                Indirection::Indirect { index: 0 },
            ),
            split: None,
            filter: Some(lightvn_1_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    const fn lightvn_2() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "LightVN2",
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF16),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X64(X64StackSlot(6))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(lightvn_2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    const fn lightvn_parse() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Light.VN.16",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(lightvn_commonfilter),
            text_fun: Some(lightvn_parse_text_fun),
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    const fn lightvn_xref() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Light.VN.12",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(lightvn_commonfilter),
            text_fun: Some(lightvn_xref_text_fun),
            line_separator: &[],
        }
    }
}

pub fn lightvn_1_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    if units.len() >= 2 && units[units.len() - 2..] == ['\\' as u16, 'w' as u16] {
        let keep = units.len() - 2;
        buffer.assign_utf16(&units[..keep]);
    }
}

pub fn lightvn_2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    if all_ascii_utf16(&units) {
        buffer.clear();
        return;
    }
    let asset_paths: &[&[u16]] = &[
        &[b'.' as u16, b'r' as u16, b'p' as u16, b'y' as u16],
        &[b'.' as u16, b'r' as u16, b'p' as u16, b'a' as u16],
        &[b'.' as u16, b'p' as u16, b'y' as u16],
        &[b'.' as u16, b'p' as u16, b'y' as u16, b'c' as u16],
        &[b'.' as u16, b't' as u16, b'x' as u16, b't' as u16],
        &[b'.' as u16, b'p' as u16, b'n' as u16, b'g' as u16],
        &[b'.' as u16, b'j' as u16, b'p' as u16, b'g' as u16],
        &[b'.' as u16, b'b' as u16, b'm' as u16, b'p' as u16],
        &[b'.' as u16, b'm' as u16, b'p' as u16, b'3' as u16],
        &[b'.' as u16, b'o' as u16, b'g' as u16, b'g' as u16],
        &[
            b'.' as u16,
            b'w' as u16,
            b'e' as u16,
            b'b' as u16,
            b'm' as u16,
        ],
        &[b'.' as u16, b'm' as u16, b'p' as u16, b'4' as u16],
        &[b'.' as u16, b'o' as u16, b't' as u16, b'f' as u16],
        &[b'.' as u16, b't' as u16, b't' as u16, b'f' as u16],
        &[
            b'D' as u16,
            b'a' as u16,
            b't' as u16,
            b'a' as u16,
            b'/' as u16,
        ],
    ];
    for path in asset_paths {
        if units.windows(path.len()).any(|w| w == *path) {
            buffer.clear();
            return;
        }
    }
    let collapsed = re_sub_utf16(&units, r"\[(.*?)\]<(.*?)>", "$1");
    buffer.assign_utf16(&collapsed);
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LightVnAdapter;

impl LightVnAdapter {
    pub const fn name(self) -> &'static str {
        "LightVN"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(lightvn_custom_check)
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
            self.discover_1(input),
            self.discover_parse(input),
            self.discover_xref(input),
        ] {
            if let DiscoveryResult::Found(mut found) = part {
                candidates.append(&mut found);
            }
        }
        if !candidates.is_empty() {
            return DiscoveryResult::Found(candidates);
        }
        self.discover_2(input)
    }

    fn discover_1(self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(&LIGHTVN_1_SIGNATURE);
        let aligned = pattern(&CC_CC_CC_CC);
        let mut candidates = Vec::new();
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = reverse_find_in_range(&aligned, range, match_address, 0x100)
                    .and_then(|pad| pad.checked_add(4))
                {
                    candidates.push(HookCandidate {
                        address,
                        config: HookConfig::lightvn_1(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }

    fn discover_parse(self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(&LIGHTVN_PARSE_SIGNATURE);
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) =
                    find_enclosing_aligned_function_strict(range, match_address, MAX_FUNCTION_SIZE)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::lightvn_parse(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_xref(self, input: &dyn ScanInput) -> DiscoveryResult {
        let lea_pattern = pattern(&LEA_PREFIX);
        let prologue = pattern(&PROLOGUE_5541);
        let mut candidates = Vec::new();
        for check_string in XREF_CHECK_STRINGS {
            let Some(string_addr) = input.ranges().iter().find_map(|range| {
                let offset = find_utf16_in_range(range, check_string)?;
                range.base.checked_add(offset)
            }) else {
                continue;
            };
            for range in executable_ranges(input) {
                for offset in lea_pattern.scan(&range.bytes) {
                    let Some(lea_addr) = range.base.checked_add(offset) else {
                        continue;
                    };

                    let Some(disp_idx) = offset.checked_add(3) else {
                        continue;
                    };
                    let Some(disp_bytes) = range.bytes.get(disp_idx..disp_idx + 4) else {
                        continue;
                    };
                    let disp = i32::from_le_bytes(disp_bytes.try_into().expect("4-byte slice"));
                    let ref_addr = lea_addr.wrapping_add(7).wrapping_add(disp as i64 as usize);
                    if ref_addr != string_addr {
                        continue;
                    }
                    let Some(function_addr) =
                        find_enclosing_aligned_function_strict(range, lea_addr, 0x2000)
                    else {
                        continue;
                    };

                    if let Some(later) =
                        reverse_find_in_range_aligned(&prologue, range, lea_addr, 0x2000, 0, true)
                            .filter(|&later| later > function_addr)
                    {
                        candidates.push(HookCandidate {
                            address: later,
                            config: HookConfig::lightvn_xref(),
                        });
                        continue;
                    }
                    candidates.push(HookCandidate {
                        address: function_addr,
                        config: HookConfig::lightvn_xref(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }

    fn discover_2(self, input: &dyn ScanInput) -> DiscoveryResult {
        let signature = pattern(&LIGHTVN_2_SIGNATURE);
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::lightvn_2(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

fn find_utf16_in_range(range: &ScanRange, units: &[u16]) -> Option<usize> {
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let pattern = BytePattern::from_bytes_mask(&bytes, &vec![u8::MAX; bytes.len()])
        .expect("UTF-16 string pattern is explicit");
    pattern.find(&range.bytes)
}

fn lightvn_custom_check(input: &dyn DetectionInput) -> bool {
    check_file_any(
        input,
        &[
            FileEvidence::parse("Data/Scripts/title.txt"),
            FileEvidence::parse("Data/data*.vndat"),
            FileEvidence::parse("Scripts/000_title.txt"),
        ],
    ) || check_file_all(
        input,
        &[
            FileEvidence::parse("LightTests.exe"),
            FileEvidence::parse("BugTrap.dll"),
            FileEvidence::parse("libGLESv2.dll"),
            FileEvidence::parse("libEGL.dll"),
        ],
    )
}

super::impl_engine_adapter!(LightVnAdapter, certain);

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}
#[cfg(test)]
#[path = "../../tests/unit/engine/lightvn.rs"]
mod tests;
