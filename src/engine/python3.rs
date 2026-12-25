use super::check::CheckBy;
#[cfg(target_arch = "x86_64")]
use super::config::{EmbedOp, Register};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding,
};
use super::python2::renpy_common_filter;
use super::renpy_host::RenpyHostBridge;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput,
};
use crate::context::HookContext;
use crate::engine::pipeline::MemoryReader;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) const SYMBOL: &str = "PyUnicode_Format";

pub(crate) const FROM_KIND_AND_DATA: &str = "PyUnicode_FromKindAndData";

pub(crate) static PY3_FROM_KIND_AND_DATA: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn set_py3_from_kind_and_data(address: usize) {
    PY3_FROM_KIND_AND_DATA.store(address, Ordering::Relaxed);
}

pub(crate) fn is_python3_module(module: &str) -> bool {
    let module = module.to_ascii_lowercase();
    (0..=20).any(|minor| {
        module == format!("python3{minor}.dll") || module == format!("libpython3.{minor}.dll")
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PyUnicodeKind {
    OneByte,
    TwoByte,
    FourByte,
}

impl PyUnicodeKind {
    const fn unit_width(self) -> usize {
        match self {
            Self::OneByte => 1,
            Self::TwoByte => 2,
            Self::FourByte => 4,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PyUnicodeText {
    pub kind: PyUnicodeKind,
    pub units: Vec<u32>,

    pub split: bool,
}

impl PyUnicodeText {
    pub fn to_utf16_units(&self) -> Vec<u16> {
        match self.kind {
            PyUnicodeKind::OneByte => self.units.iter().map(|&u| u as u16).collect(),
            PyUnicodeKind::TwoByte => self.units.iter().map(|&u| u as u16).collect(),
            PyUnicodeKind::FourByte => {
                let mut out = Vec::with_capacity(self.units.len());
                for &scalar in &self.units {
                    match char::from_u32(scalar) {
                        Some(c) => out.extend(c.encode_utf16(&mut [0u16; 2]).iter().copied()),
                        None => out.push(0xfffd),
                    }
                }
                out
            }
        }
    }
}

pub fn parse_py_unicode_object(
    object: &[u8],
    ptr_width: usize,
    reader: &dyn MemoryReader,
) -> Option<PyUnicodeText> {
    let meta = py_unicode_meta(object, ptr_width)?;
    let data_len = meta.length.checked_mul(meta.kind.unit_width())?;
    let units = if meta.compact {
        let data = object.get(meta.data_offset..meta.data_offset.checked_add(data_len)?)?;
        decode_units(data, meta.kind.unit_width())
    } else {
        let data_ptr = read_pointer_at(object, meta.data_offset, ptr_width)?;
        if data_ptr == 0 {
            return None;
        }
        decode_units(&reader.read(data_ptr, data_len)?, meta.kind.unit_width())
    };
    if units.len() != meta.length {
        return None;
    }
    let split = checkgood_units(&units)?;
    Some(PyUnicodeText {
        kind: meta.kind,
        units,
        split,
    })
}

fn decode_units(data: &[u8], unit_width: usize) -> Vec<u32> {
    data.chunks_exact(unit_width)
        .map(|unit| match unit_width {
            1 => unit[0] as u32,
            2 => u16::from_le_bytes([unit[0], unit[1]]) as u32,
            _ => u32::from_le_bytes([unit[0], unit[1], unit[2], unit[3]]),
        })
        .collect()
}

fn read_pointer_at(bytes: &[u8], offset: usize, ptr_width: usize) -> Option<usize> {
    match ptr_width {
        8 => {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(bytes.get(offset..offset + 8)?);
            Some(u64::from_le_bytes(buf) as usize)
        }
        4 => {
            let mut buf = [0u8; 4];
            buf.copy_from_slice(bytes.get(offset..offset + 4)?);
            Some(u32::from_le_bytes(buf) as usize)
        }
        _ => None,
    }
}

fn checkgood_units(units: &[u32]) -> Option<bool> {
    let mut last_is_percent = false;
    let mut split = false;
    for &unit in units {
        if unit == '%' as u32 {
            last_is_percent = true;
            split = true;
        } else if last_is_percent && py_is_alnum(unit) {
            return None;
        }
    }
    Some(split)
}

pub fn checkgood_utf8(bytes: &[u8]) -> Option<bool> {
    let mut last_is_percent = false;
    let mut split = false;
    for &byte in bytes {
        if byte == b'%' {
            last_is_percent = true;
            split = true;
        } else if last_is_percent && py_is_alnum(byte as u32) {
            return None;
        }
    }
    Some(split)
}

fn py_is_alnum(c: u32) -> bool {
    (b'A' as u32..=b'Z' as u32).contains(&c)
        || (b'a' as u32..=b'z' as u32).contains(&c)
        || (b'0' as u32..=b'9' as u32).contains(&c)
}

fn py_unicode_meta(bytes: &[u8], ptr_width: usize) -> Option<PyUnicodeMeta> {
    let length_offset = ptr_width.checked_mul(2)?;
    let state_offset = ptr_width.checked_mul(4)?;
    let mut state = [0u8; 4];
    state.copy_from_slice(bytes.get(state_offset..state_offset + 4)?);

    let kind_bits = (state[0] >> 2) & 0b111;
    let kind = match kind_bits {
        0 | 2 => PyUnicodeKind::TwoByte,
        1 => PyUnicodeKind::OneByte,
        4 => PyUnicodeKind::FourByte,
        _ => return None,
    };
    let length = read_ssize(bytes, length_offset, ptr_width)?;
    let length = usize::try_from(length).ok()?;

    let compact = (state[0] >> 5) & 1 != 0;
    let ascii = (state[0] >> 6) & 1;

    let data_offset = if compact && ascii != 0 {
        ptr_width.checked_mul(6)?
    } else {
        ptr_width.checked_mul(9)?
    };
    Some(PyUnicodeMeta {
        kind,
        length,
        data_offset,
        compact,
    })
}

struct PyUnicodeMeta {
    kind: PyUnicodeKind,
    length: usize,
    data_offset: usize,
    compact: bool,
}

fn read_ssize(bytes: &[u8], offset: usize, ptr_width: usize) -> Option<i64> {
    match ptr_width {
        8 => {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(bytes.get(offset..offset + 8)?);
            Some(i64::from_le_bytes(buf))
        }
        4 => {
            let mut buf = [0u8; 4];
            buf.copy_from_slice(bytes.get(offset..offset + 4)?);
            Some(i64::from(i32::from_le_bytes(buf)))
        }
        _ => None,
    }
}

impl HookConfig {
    fn python3(embed_able: bool) -> Self {
        let mut hook_type = HookType::NO_CONTEXT
            .union(HookType::USING_STRING)
            .union(HookType::FULL_STRING)
            .union(HookType::CODEC_UTF16);
        if embed_able {
            hook_type = hook_type.union(HookType::EMBED_ABLE);
        }
        Self {
            architecture: Architecture::X64,
            name: "python3",
            hook_type,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,

            filter: Some(renpy_common_filter),
            text_fun: Some(python3_text_fun),
            line_separator: &[],
        }
    }
}

pub fn python3_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let ptr = arg1(context);
    if ptr == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    let ptr_width = 8usize;
    #[cfg(target_arch = "x86")]
    let ptr_width = 4usize;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let ptr_width = 8usize;

    const HEADER_WORDS: usize = 10;
    let Some(header) = crate::engine::safe_read::bytes(ptr, ptr_width * HEADER_WORDS) else {
        return;
    };
    let Some(meta) = py_unicode_meta(&header, ptr_width) else {
        return;
    };
    let Some(data_len) = meta.length.checked_mul(meta.kind.unit_width()) else {
        return;
    };
    let reader = crate::install::ProcessMemoryReader;
    let text = if meta.compact {
        let Some(total) = meta.data_offset.checked_add(data_len) else {
            return;
        };
        let Some(full) = crate::engine::safe_read::bytes(ptr, total) else {
            return;
        };
        parse_py_unicode_object(&full, ptr_width, &reader)
    } else {
        parse_py_unicode_object(&header, ptr_width, &reader)
    };
    let Some(text) = text else {
        return;
    };
    *split = if text.split { Some(1) } else { None };
    let units = text.to_utf16_units();
    buffer.assign_utf16(&units);
}

fn arg1(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx
    }
    #[cfg(target_arch = "x86")]
    {
        unsafe { *context.stack.add(1) }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        0
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Python3Adapter;

impl Python3Adapter {
    pub const fn name(self) -> &'static str {
        "python3"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::AllTrue
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn detected(self, input: &dyn DetectionInput) -> bool {
        self.detect(input) == DetectionResult::Match
    }

    pub fn discover(self, input: &dyn ExportInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        if let Some(found) = find_format_hook_candidate(input) {
            return DiscoveryResult::Found(vec![found.candidate]);
        }

        RenpyHostBridge.discover_py(input, is_python3_module)
    }
}

pub struct Python3FormatCandidate {
    pub candidate: HookCandidate,
    pub from_kind_and_data: Option<usize>,
}

pub fn find_format_hook_candidate(input: &dyn ExportInput) -> Option<Python3FormatCandidate> {
    for export in input.exports() {
        if export.symbol == SYMBOL && is_python3_module(&export.module) {
            let from_kind_and_data = input
                .exports()
                .iter()
                .find(|candidate| {
                    candidate.symbol == FROM_KIND_AND_DATA && candidate.module == export.module
                })
                .map(|candidate| candidate.address);
            let embed_able = from_kind_and_data.is_some();
            return Some(Python3FormatCandidate {
                candidate: HookCandidate {
                    address: export.address,
                    config: HookConfig::python3(embed_able),
                },
                from_kind_and_data,
            });
        }
    }
    None
}

const PYUNICODE_4BYTE_KIND: i32 = 4;

pub(crate) fn python3_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let address = PY3_FROM_KIND_AND_DATA.load(Ordering::Relaxed);
    if address == 0 {
        return None;
    }

    let units: Vec<u16> = translated
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let codepoints = crate::stringutils::utf16_to_utf32(&units);

    type FromKindAndData = extern "C" fn(i32, *const std::ffi::c_void, isize) -> usize;
    let from_kind_and_data: FromKindAndData = unsafe { std::mem::transmute(address) };
    let object = from_kind_and_data(
        PYUNICODE_4BYTE_KIND,
        codepoints.as_ptr() as *const std::ffi::c_void,
        codepoints.len() as isize,
    );

    if object == 0 {
        return None;
    }

    #[cfg(target_arch = "x86_64")]
    {
        let _ = context;
        Some(EmbedWrite {
            ops: vec![EmbedOp::RegisterValue {
                register: Register::Rcx,
                value: object,
            }],
        })
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = context;
        None
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/python3.rs"]
mod tests;
