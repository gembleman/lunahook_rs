use super::check::{CheckBy, check};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use std::sync::Mutex;

pub const ARCHIVE_FILES: &[&str] = &["*.PK", "*.PK0", "*.PKA", "*.PKB", "*.PKC"];

pub const PROLOG_SIGNATURE: &str = "80 7e 08 00 8b 7e 0c 89 06 0f 85 ?? ?? ?? ?? 8b 4e 10 8a 04 39 83 c1 01 84 c0 89 4e 10 74 ?? 3c 0a 74 ?? 3c 0d 74 ??";

pub const TEXT_SIGNATURE: &str = "83 bf 2c 03 00 00 00 8b 8f a8 02 00 00 8b 59 04 0f 85 ?? ?? ?? ?? 80 7f 30 00 0f 85 ?? ?? ?? ?? 8b 87 b4 02 00 00 8a 14 18 8d 48 01 0f b6 c2 83 f8 24 89 8f b4 02 00 00 0f 87 ?? ?? ?? ??";

pub const NAME_SIGNATURE: &str = "53 55 8b 6c 24 10 56 8b f0 8a 1e 84 db 74 ?? 57 0f b6 fb 57 83 c6 01 e8 ?? ?? ?? ?? 83 c4 04 85 c0 75 ?? f6 87 ?? ?? ?? ?? 04 74 ?? 8a e3 83 c6 01 8a 46 ff eb ??";

const ESI_TEXT_PTR_OFFSET: usize = 12;
const EDI_TEXT_OBJECT_OFFSET: usize = 680;
const TEXT_PTR_IN_OBJECT_OFFSET: usize = 4;

fn read_c_string(ptr: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE)
}

pub fn advsystem_prolog_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let esi = context.esi;
    #[cfg(target_arch = "x86_64")]
    let esi = context.rsi;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let esi = 0usize;

    if esi == 0 {
        return;
    }
    let Some(v6) = crate::engine::safe_read::u32(esi.wrapping_add(16)) else {
        return;
    };
    if v6 != 0 {
        return;
    }
    let Some(text_ptr) =
        crate::engine::safe_read::u32(esi.wrapping_add(ESI_TEXT_PTR_OFFSET)).map(|v| v as usize)
    else {
        return;
    };
    let s = read_c_string(text_ptr);
    buffer.assign_bytes(&s);
}

pub fn advsystem_prolog_filter_fun(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes();
    let replaced = crate::stringutils::str_replace_bytes(s, b"\r\n", b"\n");
    buffer.assign_bytes(&replaced);
}

pub(crate) fn advsystem_prolog_rebuild(translated: &[u8], origin_len: usize) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut s = crate::stringutils::str_replace_bytes(translated, b"\n", b"\r\n");
    s.truncate(origin_len);
    s.push(0);
    s
}

pub(crate) fn advsystem_prolog_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    #[cfg(target_arch = "x86")]
    let esi = context.esi;
    #[cfg(target_arch = "x86_64")]
    let esi = context.rsi;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let esi = 0usize;

    if esi == 0 {
        return None;
    }
    let v6 = crate::engine::safe_read::u32(esi.wrapping_add(16))?;
    if v6 != 0 {
        return None;
    }
    let text_ptr = crate::engine::safe_read::u32(esi.wrapping_add(ESI_TEXT_PTR_OFFSET))? as usize;
    if text_ptr == 0 {
        return None;
    }
    let origin = read_c_string(text_ptr);
    if origin.is_empty() {
        return None;
    }
    let bytes = advsystem_prolog_rebuild(translated, origin.len());
    Some(EmbedWrite::in_place(text_ptr, bytes))
}

pub fn advsystem_text_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let edi = context.edi;
    #[cfg(target_arch = "x86_64")]
    let edi = context.rdi;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let edi = 0usize;

    if edi == 0 {
        return;
    }
    let Some(v5) = crate::engine::safe_read::u32(edi.wrapping_add(692)) else {
        return;
    };
    if v5 != 0 {
        return;
    }
    let Some(text_object) =
        crate::engine::safe_read::u32(edi.wrapping_add(EDI_TEXT_OBJECT_OFFSET)).map(|v| v as usize)
    else {
        return;
    };
    if text_object == 0 {
        return;
    }
    let Some(text_ptr) =
        crate::engine::safe_read::u32(text_object.wrapping_add(TEXT_PTR_IN_OBJECT_OFFSET))
            .map(|v| v as usize)
    else {
        return;
    };
    let s = read_c_string(text_ptr);
    buffer.assign_bytes(&s);
}

static ADVSYSTEM_TEXT_HASL: Mutex<bool> = Mutex::new(false);

pub fn advsystem_text_filter_fun(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let mut s = crate::stringutils::str_replace_bytes(buffer.as_bytes(), b"\r\n", b"\n");
    if s.ends_with(b"$L") {
        s.truncate(s.len() - 2);
        if let Ok(mut hasl) = ADVSYSTEM_TEXT_HASL.lock() {
            *hasl = true;
        }
    }
    buffer.assign_bytes(&s);
}

pub(crate) fn advsystem_text_rebuild(translated: &[u8], hasl: bool, origin_len: usize) -> Vec<u8> {
    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut s = translated.to_vec();
    if hasl {
        s.extend_from_slice(b"$L");
    }
    let mut s = crate::stringutils::str_replace_bytes(&s, b"\n", b"\r\n");
    s.truncate(origin_len);
    s.push(0);
    s
}

pub(crate) fn advsystem_text_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    #[cfg(target_arch = "x86")]
    let edi = context.edi;
    #[cfg(target_arch = "x86_64")]
    let edi = context.rdi;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let edi = 0usize;

    if edi == 0 {
        return None;
    }
    let v5 = crate::engine::safe_read::u32(edi.wrapping_add(692))?;
    if v5 != 0 {
        return None;
    }
    let text_object =
        crate::engine::safe_read::u32(edi.wrapping_add(EDI_TEXT_OBJECT_OFFSET))? as usize;
    if text_object == 0 {
        return None;
    }
    let text_ptr =
        crate::engine::safe_read::u32(text_object.wrapping_add(TEXT_PTR_IN_OBJECT_OFFSET))?
            as usize;
    if text_ptr == 0 {
        return None;
    }
    let origin = read_c_string(text_ptr);
    if origin.is_empty() {
        return None;
    }
    let hasl = ADVSYSTEM_TEXT_HASL
        .lock()
        .map(|mut guard| std::mem::replace(&mut *guard, false))
        .unwrap_or(false);
    let bytes = advsystem_text_rebuild(translated, hasl, origin.len());
    Some(EmbedWrite::in_place(text_ptr, bytes))
}

impl HookConfig {
    pub fn advsystem_prolog() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ADVSystem",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Esi),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(advsystem_prolog_filter_fun),
            text_fun: Some(advsystem_prolog_text_fun),
            line_separator: &[],
        }
    }

    pub fn advsystem_text() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ADVSystem",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edi),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(advsystem_text_filter_fun),
            text_fun: Some(advsystem_text_text_fun),
            line_separator: &[],
        }
    }

    pub fn advsystem_name() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ADVSystem",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdvSystemAdapter;

impl AdvSystemAdapter {
    pub const fn name(self) -> &'static str {
        "ADVSystem"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(ARCHIVE_FILES)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let prolog_pat = BytePattern::must_parse(PROLOG_SIGNATURE);
        let text_pat = BytePattern::must_parse(TEXT_SIGNATURE);
        let name_pat = BytePattern::must_parse(NAME_SIGNATURE);

        let mut prolog_cand = None;
        let mut text_cand = None;
        let mut name_cand = None;

        for range in input.ranges() {
            if prolog_cand.is_none() {
                let addr = prolog_pat
                    .find(&range.bytes)
                    .and_then(|off| range.base.checked_add(off));
                if let Some(addr) = addr {
                    prolog_cand = Some(HookCandidate {
                        address: addr,
                        config: HookConfig::advsystem_prolog(),
                    });
                }
            }
            if text_cand.is_none() {
                let addr = text_pat
                    .find(&range.bytes)
                    .and_then(|off| range.base.checked_add(off));
                if let Some(addr) = addr {
                    text_cand = Some(HookCandidate {
                        address: addr,
                        config: HookConfig::advsystem_text(),
                    });
                }
            }
            if name_cand.is_none() {
                let addr = name_pat
                    .find(&range.bytes)
                    .and_then(|off| range.base.checked_add(off));
                if let Some(addr) = addr {
                    name_cand = Some(HookCandidate {
                        address: addr,
                        config: HookConfig::advsystem_name(),
                    });
                }
            }
        }

        if let (Some(p), Some(t), Some(n)) = (prolog_cand, text_cand, name_cand) {
            DiscoveryResult::Found(vec![p, t, n])
        } else {
            DiscoveryResult::NoMatch
        }
    }
}

super::impl_engine_adapter!(AdvSystemAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/advsystem.rs"]
mod tests;
