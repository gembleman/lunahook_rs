use super::check::{CheckBy, check};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, StackSlot, X64StackSlot, resolve_scan_match,
};
use super::scan::MAX_FUNCTION_SIZE;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

const XX: u8 = 0x11;

const AGES7_1_SIGNATURE: [u8; 14] = [
    0x48, XX, XX, 0xb0, 0xfe, 0xff, 0xff, 0x4c, XX, XX, 0xb8, 0x01, 0x00, 0x00,
];

const AGES7_2_SIGNATURE: [u8; 17] = [
    0x48, XX, XX, 0x10, 0x48, XX, XX, 0xb0, 0x01, 0x00, 0x00, XX, XX, 0xc0, 0x08, 0x00, 0x00,
];

const AGES7_3_SIGNATURE: [u8; 29] = [
    0x48, 0x8b, 0x1b, 0x48, 0x8b, 0x01, 0x48, 0x8b, 0xd3, 0xff, 0x10, 0x48, 0x8b, 0x45, 0xc8, 0x48,
    0x8b, 0x4d, 0xc0, 0x48, 0x2b, 0xc1, 0x48, 0xc1, 0xf8, 0x03, 0x48, 0x85, 0xc0,
];

const AGES7_5_SIGNATURE: [u8; 82] = [
    0x49, 0x8b, 0x8d, XX, XX, XX, XX, 0x4c, 0x8d, XX, XX, 0x48, 0x83, XX, XX, 0x10, 0x4c, 0x0f, XX,
    XX, XX, 0x48, 0x81, 0xc1, XX, XX, XX, XX, 0x48, 0x8d, 0x54, XX, XX, 0xe8, XX, XX, XX, XX, 0x0f,
    0x10, 0x00, 0x0f, 0x29, XX, XX, 0x4c, 0x8d, XX, XX, 0x48, 0x83, XX, XX, 0x10, 0x4c, 0x0f, XX,
    XX, XX, 0x49, 0x8b, 0x8d, XX, XX, XX, XX, 0x48, 0x81, 0xc1, XX, XX, XX, XX, 0x48, 0x8d, 0x55,
    XX, 0xe8, XX, XX, XX, XX,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("AGES7 signature is a non-empty pattern")
}

impl HookConfig {
    const fn ages7_common(
        name: &'static str,
        source: ExtractionSource,
        text_fun: Option<crate::params::TextFun>,
    ) -> Self {
        Self {
            architecture: Architecture::X64,
            name,
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(source, SourceEncoding::Utf8, Indirection::Direct),
            split: None,
            filter: None,
            text_fun,
            line_separator: &[],
        }
    }

    const fn ages7_1() -> Self {
        Self::ages7_common("Ages7_1", ExtractionSource::Register(Register::Rdi), None)
    }

    const fn ages7_2() -> Self {
        Self::ages7_common("Ages7_2", ExtractionSource::Register(Register::Rdi), None)
    }

    const fn ages7_3() -> Self {
        Self::ages7_common("Ages7_3", ExtractionSource::Register(Register::Rbx), None)
    }

    const fn ages7_4() -> Self {
        Self::ages7_common("Ages7_4", ExtractionSource::Register(Register::Rbx), None)
    }

    const fn ages7_5() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Ages7_5",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::FULL_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X64(X64StackSlot(0))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(ages7_5_text_fun),
            line_separator: &[],
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn read_c_string(ptr: usize) -> String {
    let bytes = crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE);
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn ages7_5_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    {
        let name = read_c_string(context.r8);
        let text = read_c_string(context.rdi);
        let text = text
            .replace("\\w", "")
            .replace("\\p", "")
            .replace("\\n", "\n");
        let mut combined = name;
        combined.push_str(&text);
        buffer.assign_bytes(combined.as_bytes());
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, _hp, buffer, _split);
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ages7Adapter;

impl Ages7Adapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "Ages7_1"
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(&["obb\\pack.bin", "erc_nospfx.dll"])
    }

    pub fn ages7_1_signature(self) -> BytePattern {
        pattern(&AGES7_1_SIGNATURE)
    }

    pub fn ages7_2_signature(self) -> BytePattern {
        pattern(&AGES7_2_SIGNATURE)
    }

    pub fn ages7_3_signature(self) -> BytePattern {
        pattern(&AGES7_3_SIGNATURE)
    }

    pub fn ages7_5_signature(self) -> BytePattern {
        pattern(&AGES7_5_SIGNATURE)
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
            self.discover_part1(input),
            self.discover_part2(input),
            self.discover_part3(input),
        ] {
            if let DiscoveryResult::Found(mut found) = part {
                candidates.append(&mut found);
            }
        }
        if !candidates.is_empty() {
            return DiscoveryResult::Found(candidates);
        }
        self.discover_part5(input)
    }

    fn discover_part1(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_raw_plus_enclosing(input, self.ages7_1_signature(), true)
    }

    fn discover_part2(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_raw_plus_enclosing(input, self.ages7_2_signature(), false)
    }

    fn discover_raw_plus_enclosing(
        self,
        input: &dyn ScanInput,
        pattern: BytePattern,
        is_part1: bool,
    ) -> DiscoveryResult {
        for range in executable_ranges(input) {
            for offset in pattern.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                let mut candidates = Vec::with_capacity(2);
                if let Some(address) =
                    resolve_scan_match(AddressResolution::MatchOffset, range, match_address)
                {
                    candidates.push(HookCandidate {
                        address,
                        config: if is_part1 {
                            HookConfig::ages7_1()
                        } else {
                            HookConfig::ages7_2()
                        },
                    });
                }
                if let Some(address) = resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) {
                    candidates.push(HookCandidate {
                        address,
                        config: HookConfig::ages7_3(),
                    });
                }
                if candidates.is_empty() {
                    break;
                }
                return DiscoveryResult::Found(candidates);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_part3(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pattern = self.ages7_3_signature();
        for range in executable_ranges(input) {
            for offset in pattern.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = resolve_scan_match(
                    AddressResolution::MatchPlusConstant { constant: 3 },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::ages7_4(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_part5(self, input: &dyn ScanInput) -> DiscoveryResult {
        let pattern = self.ages7_5_signature();
        for range in executable_ranges(input) {
            for offset in pattern.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = resolve_scan_match(
                    AddressResolution::MatchPlusConstant { constant: 33 },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::ages7_5(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(Ages7Adapter);

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}
#[cfg(test)]
#[path = "../../tests/unit/engine/ages7.rs"]
mod tests;
