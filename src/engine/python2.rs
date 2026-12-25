use super::check::CheckBy;
#[cfg(target_arch = "x86_64")]
use super::config::Register;
use super::config::{
    EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding,
};
use super::renpy_host::RenpyHostBridge;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput,
};
use crate::context::HookContext;
use crate::filters::{FilterBuffer, string_filter_utf16, string_replacer_utf16};
use crate::params::{HookParam, HookType};
use crate::protocol::TEXT_BUFFER_SIZE;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) const SYMBOL: &str = "PyUnicodeUCS2_Format";

pub(crate) const FROM_OBJECT: &str = "PyUnicodeUCS2_FromObject";

pub(crate) const FROM_UNICODE: &str = "PyUnicodeUCS2_FromUnicode";

pub(crate) static PY2_FROM_UNICODE: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn set_py2_from_unicode(address: usize) {
    PY2_FROM_UNICODE.store(address, Ordering::Relaxed);
}

pub(crate) fn is_python2_module(module: &str) -> bool {
    let module = module.to_ascii_lowercase();
    (0..=8).any(|minor| {
        module == format!("python2{minor}.dll") || module == format!("libpython2.{minor}.dll")
    })
}

pub(crate) fn python2_minor(module: &str) -> Option<u8> {
    let module = module.to_ascii_lowercase();
    let rest = module
        .strip_prefix("python2")
        .or_else(|| module.strip_prefix("libpython2."))?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

struct Py2UnicodeMeta {
    str_ptr: usize,
    length: usize,
}

fn py2_unicode_meta(bytes: &[u8], ptr_width: usize) -> Option<Py2UnicodeMeta> {
    let length_offset = ptr_width.checked_mul(2)?;
    let str_offset = ptr_width.checked_mul(3)?;
    let length = read_ssize(bytes, length_offset, ptr_width)?;
    let length = usize::try_from(length).ok()?;
    let str_ptr = read_pointer(bytes, str_offset, ptr_width)?;
    Some(Py2UnicodeMeta { str_ptr, length })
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

fn read_pointer(bytes: &[u8], offset: usize, ptr_width: usize) -> Option<usize> {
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

fn parse_py2_units(buffer: &[u8], length: usize) -> Option<Vec<u16>> {
    let byte_len = length.checked_mul(2)?;
    let data = buffer.get(..byte_len)?;
    let mut units = Vec::with_capacity(length);
    for pair in data.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    Some(units)
}

fn py2_split(units: &[u16]) -> Option<bool> {
    if !units.contains(&('%' as u16)) {
        return Some(false);
    }
    let late = units.len().saturating_sub(1);
    let mut i = 0;
    while i < late {
        if units[i] == ('%' as u16) && is_alnum(units[i + 1]) {
            return None;
        }
        i += 1;
    }
    Some(true)
}

fn is_alnum(c: u16) -> bool {
    (b'A' as u16..=b'Z' as u16).contains(&c)
        || (b'a' as u16..=b'z' as u16).contains(&c)
        || (b'0' as u16..=b'9' as u16).contains(&c)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Py2UnicodeText {
    pub units: Vec<u16>,

    pub split: bool,
}

pub fn parse_py2_unicode_object(
    object: &[u8],
    buffer: &[u8],
    ptr_width: usize,
) -> Option<Py2UnicodeText> {
    let meta = py2_unicode_meta(object, ptr_width)?;
    if meta.length > TEXT_BUFFER_SIZE / 2 {
        return None;
    }
    if meta.str_ptr == 0 && meta.length > 0 {
        return None;
    }
    let units = parse_py2_units(buffer, meta.length)?;
    let split = py2_split(&units)?;
    Some(Py2UnicodeText { units, split })
}

impl HookConfig {
    fn python2(architecture: Architecture, embed_able: bool) -> Self {
        let mut hook_type = HookType::CODEC_UTF16
            .union(HookType::USING_STRING)
            .union(HookType::NO_CONTEXT)
            .union(HookType::FULL_STRING);
        if embed_able {
            hook_type = hook_type.union(HookType::EMBED_ABLE);
        }
        Self {
            architecture,
            name: "python2",
            hook_type,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,

            filter: Some(renpy_common_filter),
            text_fun: Some(python2_text_fun),
            line_separator: &[],
        }
    }
}

pub fn python2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let ptr = arg1(context);
    if ptr == 0 {
        return;
    }

    let ptr_width = std::mem::size_of::<usize>();

    let Some(header) = crate::engine::safe_read::bytes(ptr, ptr_width * 6) else {
        return;
    };
    let Some(meta) = py2_unicode_meta(&header, ptr_width) else {
        return;
    };
    let Some(byte_len) = meta.length.checked_mul(2) else {
        return;
    };
    if meta.length > TEXT_BUFFER_SIZE / 2 || meta.str_ptr == 0 {
        return;
    }
    let Some(wide) = crate::engine::safe_read::bytes(meta.str_ptr, byte_len) else {
        return;
    };
    let Some(text) = parse_py2_unicode_object(&header, &wide, ptr_width) else {
        return;
    };
    *split = if text.split { Some(1) } else { None };
    buffer.assign_utf16(&text.units);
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

pub fn renpy_common_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let view = buffer.as_utf16();
    let mut units = py2_unwrap(
        &view,
        &[b'{' as u16, b'b' as u16, b'}' as u16],
        &tb(b"{/b}"),
    );
    units = py2_unwrap(&units, &tb(b"{i}"), &tb(b"{/i}"));
    units = py2_unwrap(&units, &tb(b"{u}"), &tb(b"{/u}"));
    units = py2_unwrap(&units, &tb(b"{s}"), &tb(b"{/s}"));
    units = py2_unwrap_param(&units, &tb(b"{b="), &tb(b"{/b}"));
    units = py2_unwrap_param(&units, &tb(b"{i="), &tb(b"{/i}"));
    units = py2_unwrap_param(&units, &tb(b"{u="), &tb(b"{/u}"));
    units = py2_unwrap_param(&units, &tb(b"{s="), &tb(b"{/s}"));
    units = py2_unwrap_param(&units, &tb(b"{outlinecolor="), &tb(b"{/outlinecolor}"));
    units = py2_unwrap_param(&units, &tb(b"{outlinealpha="), &tb(b"{/outlinealpha}"));
    units = py2_unwrap(&units, &tb(b"{plain}"), &tb(b"{/plain}"));
    units = py2_unwrap_param(&units, &tb(b"{alpha="), &tb(b"{/alpha}"));
    units = py2_unwrap_param(&units, &tb(b"{color="), &tb(b"{/color}"));
    units = py2_unwrap_param(&units, &tb(b"{size="), &tb(b"{/size}"));
    units = py2_unwrap_param(&units, &tb(b"{font="), &tb(b"{/font}"));
    units = py2_unwrap_param(&units, &tb(b"{cps="), &tb(b"{/cps}"));
    units = py2_unwrap(&units, &tb(b"{cps}"), &tb(b"{/cps}"));
    units = py2_unwrap_param(&units, &tb(b"{a="), &tb(b"{/a}"));
    units = py2_unwrap_param(&units, &tb(b"{k="), &tb(b"{/k}"));
    buffer.assign_utf16(&units);

    for tag in [
        b"{done}".as_slice(),
        b"{p}".as_slice(),
        b"{nw}".as_slice(),
        b"{noalt}".as_slice(),
        b"{w}".as_slice(),
        b"{fast}".as_slice(),
        b"{clear}".as_slice(),
    ] {
        string_filter_utf16(buffer, &tb(tag));
    }
    for prefix in [
        b"{p=".as_slice(),
        b"{w=".as_slice(),
        b"{space=".as_slice(),
        b"{vspace=".as_slice(),
        b"{image=".as_slice(),
    ] {
        let units = buffer.as_utf16();
        buffer.assign_utf16(&py2_remove_param(&units, &tb(prefix)));
    }

    let units = buffer.as_utf16();
    let units = py2_unwrap_trace(
        &units,
        &tb(b"{rb}"),
        &tb(b"{rb}"),
        &tb(b"{rt"),
        &tb(b"{rt}"),
    );
    let units = py2_unwrap_trace(
        &units,
        &tb(b"{rby}"),
        &tb(b"{rby}"),
        &tb(b"{rty"),
        &tb(b"{rty}"),
    );
    buffer.assign_utf16(&units);

    string_replacer_utf16(buffer, &tb(b"{{"), &tb(b"{"));
}

fn py2_unwrap(units: &[u16], open: &[u16], close: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len());
    let mut cursor = 0usize;
    while cursor < units.len() {
        match py2_find(&units[cursor..], open) {
            None => {
                out.extend_from_slice(&units[cursor..]);
                break;
            }
            Some(rel) => {
                let open_pos = cursor + rel;
                out.extend_from_slice(&units[cursor..open_pos]);
                let content_start = open_pos + open.len();
                match py2_find_in_line(&units[content_start..], close) {
                    Some(rel_close) => {
                        let close_pos = content_start + rel_close;
                        out.extend_from_slice(&units[content_start..close_pos]);
                        cursor = close_pos + close.len();
                    }
                    None => {
                        out.push(units[open_pos]);
                        cursor = open_pos + 1;
                    }
                }
            }
        }
    }
    out
}

fn py2_unwrap_param(units: &[u16], prefix: &[u16], close: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len());
    let mut cursor = 0usize;
    while cursor < units.len() {
        match py2_find(&units[cursor..], prefix) {
            None => {
                out.extend_from_slice(&units[cursor..]);
                break;
            }
            Some(rel) => {
                let open_pos = cursor + rel;
                out.extend_from_slice(&units[cursor..open_pos]);
                let after_prefix = open_pos + prefix.len();
                match py2_find_in_line(&units[after_prefix..], &[b'}' as u16]) {
                    None => {
                        out.push(units[open_pos]);
                        cursor = open_pos + 1;
                    }
                    Some(rel_brace) => {
                        let content_start = after_prefix + rel_brace + 1;
                        match py2_find_in_line(&units[content_start..], close) {
                            Some(rel_close) => {
                                let close_pos = content_start + rel_close;
                                out.extend_from_slice(&units[content_start..close_pos]);
                                cursor = close_pos + close.len();
                            }
                            None => {
                                out.push(units[open_pos]);
                                cursor = open_pos + 1;
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn py2_remove_param(units: &[u16], prefix: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len());
    let mut cursor = 0usize;
    while cursor < units.len() {
        match py2_find(&units[cursor..], prefix) {
            None => {
                out.extend_from_slice(&units[cursor..]);
                break;
            }
            Some(rel) => {
                let open_pos = cursor + rel;
                out.extend_from_slice(&units[cursor..open_pos]);
                let after_prefix = open_pos + prefix.len();
                match py2_find_in_line(&units[after_prefix..], &[b'}' as u16]) {
                    None => {
                        out.push(units[open_pos]);
                        cursor = open_pos + 1;
                    }
                    Some(rel_brace) => {
                        cursor = after_prefix + rel_brace + 1;
                    }
                }
            }
        }
    }
    out
}

fn py2_unwrap_trace(
    units: &[u16],
    open1: &[u16],
    open2: &[u16],
    rt_prefix: &[u16],
    rt_close: &[u16],
) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len());
    let mut cursor = 0usize;
    while cursor < units.len() {
        match py2_find(&units[cursor..], open1) {
            None => {
                out.extend_from_slice(&units[cursor..]);
                break;
            }
            Some(rel1) => {
                let open1_pos = cursor + rel1;
                out.extend_from_slice(&units[cursor..open1_pos]);
                let content_start = open1_pos + open1.len();
                match py2_find_in_line(&units[content_start..], open2) {
                    None => {
                        out.push(units[open1_pos]);
                        cursor = open1_pos + 1;
                    }
                    Some(rel2) => {
                        let content_end = content_start + rel2;
                        let after_open2 = content_end + open2.len();
                        match py2_find_in_line(&units[after_open2..], rt_prefix) {
                            None => {
                                out.push(units[open1_pos]);
                                cursor = open1_pos + 1;
                            }
                            Some(rel_rt) => {
                                let after_rt_prefix = after_open2 + rel_rt + rt_prefix.len();
                                match py2_find_in_line(&units[after_rt_prefix..], &[b'}' as u16]) {
                                    None => {
                                        out.push(units[open1_pos]);
                                        cursor = open1_pos + 1;
                                    }
                                    Some(rel_brace) => {
                                        let after_rt_open = after_rt_prefix + rel_brace + 1;
                                        match py2_find_in_line(&units[after_rt_open..], rt_close) {
                                            Some(rel_rtc) => {
                                                out.extend_from_slice(
                                                    &units[content_start..content_end],
                                                );
                                                cursor = after_rt_open + rel_rtc + rt_close.len();
                                            }
                                            None => {
                                                out.push(units[open1_pos]);
                                                cursor = open1_pos + 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn py2_find(hay: &[u16], needle: &[u16]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn py2_find_in_line(hay: &[u16], needle: &[u16]) -> Option<usize> {
    let line_end = hay
        .iter()
        .position(|&u| u == b'\r' as u16 || u == b'\n' as u16)
        .unwrap_or(hay.len());
    py2_find(&hay[..line_end], needle)
}

fn tb(bytes: &[u8]) -> Vec<u16> {
    bytes.iter().map(|&b| b as u16).collect()
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Python2Adapter;

impl Python2Adapter {
    pub const fn name(self) -> &'static str {
        "python2"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::AllTrue
    }

    pub fn detect(self, _input: &dyn DetectionInput) -> DetectionResult {
        DetectionResult::NoMatch
    }

    pub fn detected(self, input: &dyn DetectionInput) -> bool {
        self.detect(input) == DetectionResult::Match
    }

    pub fn discover(self, input: &dyn ExportInput) -> DiscoveryResult {
        if let Some(found) = find_format_hook_candidate(input) {
            return DiscoveryResult::Found(vec![found.candidate]);
        }

        RenpyHostBridge.discover_py(input, |module| {
            is_python2_module(module) && python2_minor(module).is_some_and(|minor| minor > 6)
        })
    }
}

pub struct Python2FormatCandidate {
    pub candidate: HookCandidate,
    pub from_unicode: Option<usize>,
}

pub fn find_format_hook_candidate(input: &dyn ExportInput) -> Option<Python2FormatCandidate> {
    let exports = input.exports();
    for export in exports {
        if export.symbol == SYMBOL && is_python2_module(&export.module) {
            let same_module = |symbol: &str| {
                exports
                    .iter()
                    .any(|e| e.symbol == symbol && e.module == export.module)
            };
            if !same_module(FROM_OBJECT) {
                continue;
            }
            let from_unicode = exports
                .iter()
                .find(|e| e.symbol == FROM_UNICODE && e.module == export.module)
                .map(|e| e.address);
            let embed_able = from_unicode.is_some();
            return Some(Python2FormatCandidate {
                candidate: HookCandidate {
                    address: export.address,
                    config: HookConfig::python2(input.architecture(), embed_able),
                },
                from_unicode,
            });
        }
    }
    None
}

pub(crate) fn python2_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let address = PY2_FROM_UNICODE.load(Ordering::Relaxed);
    if address == 0 {
        return None;
    }

    let units: Vec<u16> = translated
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();

    type FromUnicode = extern "C" fn(*const u16, isize) -> usize;
    let from_unicode: FromUnicode = unsafe { std::mem::transmute(address) };
    let object = from_unicode(units.as_ptr(), units.len() as isize);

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
    #[cfg(target_arch = "x86")]
    {
        const FORMAT_ARG_STACK_OFFSET: usize = 4;
        Some(EmbedWrite {
            ops: vec![EmbedOp::InPlace {
                address: context.stack as usize + FORMAT_ARG_STACK_OFFSET,
                bytes: object.to_ne_bytes().to_vec(),
            }],
        })
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = context;
        None
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/python2.rs"]
mod tests;
