use super::check::CheckBy;
use super::config::{
    EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::protocol::TEXT_BUFFER_SIZE;
use std::sync::Mutex;

const XX: u8 = 0x11;

const SAKANAGL_SIGNATURE: &[u8] = &[
    0x49, 0x23, 0xc5, 0x4c, 0x89, 0xbc, 0x24, XX, XX, XX, XX, 0x48, 0x8b, 0x58, 0x38, 0xe8, XX, XX,
    XX, XX, 0x8b, 0x4b, 0x10, 0x4c, 0x63, 0xe0, 0x41, 0x03, 0xcc, 0x8d, 0x2c, 0x8d, 0x04, 0x00,
    0x00, 0x00, 0x8b, 0xcd, 0xe8, XX, XX, XX, XX, 0x4c, 0x63, 0x43, 0x10, 0x48, 0x8b, 0xc8, 0x48,
    0x8b, 0x53, 0x20, 0x4c, 0x8b, 0xf8, 0x49, 0xc1, 0xe0, 0x02, 0xe8, XX, XX, XX, XX,
];

pub const SAVE_OFFSET: usize = 15;

pub const EMIT_OFFSET: usize = 20;

static SAVED_STR: Mutex<usize> = Mutex::new(0);

#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
pub fn sakanagl_save_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    let value = context.r8;
    #[cfg(target_arch = "x86")]
    let value = 0usize;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let value = 0usize;
    let Ok(mut guard) = SAVED_STR.lock() else {
        return;
    };
    *guard = value;
}

#[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
pub fn sakanagl_emit_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    let len = context.rax;
    #[cfg(target_arch = "x86")]
    let len = 0usize;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let len = 0usize;
    let Ok(guard) = SAVED_STR.lock() else {
        return;
    };
    let ptr = *guard;
    drop(guard);
    if ptr == 0 || len == 0 {
        return;
    }
    let Some(byte_len) = len.checked_mul(4) else {
        return;
    };
    if byte_len > TEXT_BUFFER_SIZE {
        return;
    }

    let Some(buf_ptr) = crate::engine::safe_read::usize(ptr) else {
        return;
    };
    if buf_ptr == 0 {
        return;
    }
    let Some(bytes) = crate::engine::safe_read::bytes(buf_ptr, byte_len) else {
        return;
    };
    buffer.assign_bytes(&bytes);
}

pub(crate) fn sakanagl_embed_callback(
    _config: &HookConfig,
    _context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let ptr = {
        let guard = SAVED_STR.lock().ok()?;
        *guard
    };
    if ptr == 0 {
        return None;
    }

    const UTF32_UNIT_BYTES: usize = 4;
    let usable = translated.len() - (translated.len() % UTF32_UNIT_BYTES);
    let text_len = translated[..usable]
        .as_chunks::<UTF32_UNIT_BYTES>()
        .0
        .iter()
        .position(|unit| unit.iter().all(|&byte| byte == 0))
        .map_or(usable, |index| index * UTF32_UNIT_BYTES);
    let text = &translated[..text_len];
    let element_count = text.len() / UTF32_UNIT_BYTES;

    let mut buffer = Vec::with_capacity(text.len() + UTF32_UNIT_BYTES);
    buffer.extend_from_slice(text);
    buffer.extend_from_slice(&[0; UTF32_UNIT_BYTES]);

    Some(EmbedWrite {
        ops: vec![
            EmbedOp::RegisterValue {
                register: Register::Rax,
                value: element_count,
            },
            EmbedOp::PointerToMemory {
                slot_address: ptr,
                buffer,
            },
        ],
    })
}

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("sakanagl signature is a non-empty pattern")
}

impl HookConfig {
    pub fn sakanagl_save() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "sakanagldll",
            hook_type: HookType::empty(),
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf32,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(sakanagl_save_text_fun),
            line_separator: &[],
        }
    }

    pub fn sakanagl_emit() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "sakanagldll",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF32)
                .union(HookType::EMBED_ABLE),
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf32,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(sakanagl_emit_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SakanaglAdapter;

impl SakanaglAdapter {
    pub const MODULE: &'static str = "sakanagl.dll";

    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "sakanagldll"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(|_| false)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn detect_with_scan(self, input: &dyn ScanInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if input.has_module(Self::MODULE) {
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
        let signature = pattern(SAKANAGL_SIGNATURE);
        for range in merged_module_ranges(input) {
            let Some(offset) = signature.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            let Some(save_addr) = addr.checked_add(SAVE_OFFSET) else {
                continue;
            };
            let Some(emit_addr) = addr.checked_add(EMIT_OFFSET) else {
                continue;
            };
            return DiscoveryResult::Found(vec![
                HookCandidate {
                    address: save_addr,
                    config: HookConfig::sakanagl_save(),
                },
                HookCandidate {
                    address: emit_addr,
                    config: HookConfig::sakanagl_emit(),
                },
            ]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(SakanaglAdapter, certain, scan);

fn merged_module_ranges(input: &dyn ScanInput) -> Vec<ScanRange> {
    let mut source: Vec<ScanRange> = input
        .ranges()
        .iter()
        .filter(|range| range.is_module(SakanaglAdapter::MODULE))
        .cloned()
        .collect();
    source.sort_by_key(|range| range.base);
    let Some(mut cursor) = source
        .iter()
        .find_map(|range| range.module_base())
        .map(|base| base.saturating_add(0x1000))
        .or_else(|| source.first().map(|range| range.base))
    else {
        return Vec::new();
    };
    let mut merged: Vec<ScanRange> = Vec::new();
    for mut range in source {
        let Some(end) = range.base.checked_add(range.bytes.len()) else {
            break;
        };
        if end <= cursor {
            continue;
        }
        if range.base < cursor {
            let offset = cursor - range.base;
            range.bytes = range.bytes[offset..].to_vec().into();
            range.base = cursor;
        }
        if range.base != cursor || !range.executable {
            break;
        }
        cursor = range.base + range.bytes.len();
        if let Some(previous) = merged.last_mut() {
            std::sync::Arc::make_mut(&mut previous.bytes).extend_from_slice(&range.bytes);
        } else {
            merged.push(range);
        }
    }
    merged
}

#[cfg(test)]
#[path = "../../tests/unit/engine/sakanagl.rs"]
mod tests;
