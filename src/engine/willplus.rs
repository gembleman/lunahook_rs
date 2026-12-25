use super::check::{CheckBy, check};
use super::config::{
    AddressResolution, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig,
    Indirection, Register, SourceEncoding, resolve_scan_match,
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
use crate::stringutils::re_sub_utf16;

const XX: u8 = 0x11;

const WILLPLUS_SIGNATURE_1: [u8; 45] = [
    0x48, 0x8d, 0x4d, XX, 0x48, 0x83, 0x7d, XX, 0x07, 0x48, 0x0f, 0x47, 0x4d, XX, 0x48, 0xc7, 0x44,
    0x24, 0x20, 0x01, 0x00, 0x00, 0x00, 0x4c, 0x8d, 0x0d, XX, XX, XX, XX, 0x45, 0x33, 0xc0, 0x48,
    0x8b, 0x55, XX, 0xe8, XX, XX, XX, XX, 0x48, 0x8b, XX,
];

const WILLPLUS_SIGNATURE_2: [u8; 52] = [
    0x48, 0x8d, XX, XX, 0x48, 0x83, 0x7d, XX, 0x07, 0x48, 0x0f, 0x47, XX, XX, 0x48, 0x83, 0xf8,
    0x01, 0x0f, 0x82, XX, XX, XX, XX, 0x48, 0x8d, 0x1c, 0x47, 0x41, 0xb9, 0x01, 0x00, 0x00, 0x00,
    0x4c, 0x8d, 0x05, XX, XX, XX, XX, 0x48, 0x8b, XX, 0x48, 0x8b, XX, 0xe8, XX, XX, XX, XX,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("WillPlus signature is a non-empty pattern")
}

pub fn willplus_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let units = buffer.as_utf16();
    let no_newline = re_sub_utf16(&units, r"\\n　*", "");
    let colon = re_sub_utf16(&no_newline, r"\{(.*?):(.*?)\}", "$1");
    let semi = re_sub_utf16(&colon, r"\{(.*?);(.*?)\}", "$1");
    let codes = re_sub_utf16(&semi, r"%[A-Z]+", "");
    buffer.assign_utf16(&codes);
}

#[cfg(target_arch = "x86_64")]
fn read_wide_string(ptr: usize) -> Vec<u16> {
    crate::engine::safe_read::wide_string(ptr, crate::protocol::TEXT_BUFFER_SIZE / 2)
}

pub fn willplus_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    {
        if context.r8 != 0x10 && context.r8 != 0x14 {
            return;
        }

        let units = read_wide_string(context.rdx);
        buffer.assign_utf16(&units);
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, _hp, buffer, _split);
    }
}

#[cfg(target_arch = "x86_64")]
fn willplus_embed(context: &HookContext, translated: &[u8]) -> Option<EmbedWrite> {
    use crate::engine::willplus_x86::{
        prefixappendfix_utf16, translated_utf16, utf16_null_terminated_bytes,
    };

    let origin_address = context.rdx;
    if origin_address == 0 {
        return None;
    }
    let origin = read_wide_string(origin_address);
    if origin.is_empty() {
        return None;
    }
    let new_units = translated_utf16(translated);
    let rebuilt = prefixappendfix_utf16(&origin, &new_units);
    Some(EmbedWrite::register(
        Register::Rdx,
        utf16_null_terminated_bytes(&rebuilt),
    ))
}

pub(crate) fn willplus_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    #[cfg(target_arch = "x86_64")]
    {
        willplus_embed(context, translated)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (context, translated);
        None
    }
}

impl HookConfig {
    const fn willplus() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "WillPlus_2.1.0",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::EMBED_ABLE),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rdx),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(willplus_filter),
            text_fun: Some(willplus_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WillPlusAdapter;

impl WillPlusAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "WillPlus_2.1.0"
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(&["Rio.arc", "Chip*.arc"])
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
        self.discover_with_signature(input, &WILLPLUS_SIGNATURE_1)
            .or_else(|| self.discover_with_signature(input, &WILLPLUS_SIGNATURE_2))
            .unwrap_or(DiscoveryResult::NoMatch)
    }

    fn discover_with_signature(
        self,
        input: &dyn ScanInput,
        signature_bytes: &[u8],
    ) -> Option<DiscoveryResult> {
        let signature = pattern(signature_bytes);
        for range in executable_ranges(input) {
            for offset in signature.scan(&range.bytes) {
                let match_address = range.base.checked_add(offset)?;
                if let Some(address) = resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) {
                    return Some(DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::willplus(),
                    }]));
                }
            }
        }
        None
    }
}

super::impl_engine_adapter!(WillPlusAdapter);

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}

#[cfg(test)]
#[path = "../../tests/unit/engine/willplus.rs"]
mod tests;
