use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, new_line_char_to_space_a};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;
use std::sync::atomic::{AtomicI32, AtomicU8, Ordering};

const GATE_FILES: &[&str] = &["hmc.dll", "*.pkk"];

const SIG: &str = "3C 20 72 04 3C 7E 76 15 3C A1 72 04 3C DF 76 0D";

const LEN_SIG: &str = "8B 85 ?? ?? ?? ??";

const STR_SIG: &str = "8A 44 29 ??";

const SUB_WINDOW: usize = 0x100;

const MAX_STR: usize = 4096;

static LENGTH_OFFSET: AtomicI32 = AtomicI32::new(0);
static STR_OFFSET: AtomicU8 = AtomicU8::new(0);

pub fn e_erekiteru_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    static LASTLENGTH: AtomicI32 = AtomicI32::new(0);
    static LASTSLEN: AtomicI32 = AtomicI32::new(0);

    #[cfg(target_arch = "x86")]
    let ecx = context.ecx;
    #[cfg(target_arch = "x86_64")]
    let ecx = context.rcx;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let ecx = 0usize;
    if ecx == 0 {
        return;
    }
    let lengthoffset = LENGTH_OFFSET.load(Ordering::Relaxed) as i64 as usize;
    let stroffset = STR_OFFSET.load(Ordering::Relaxed) as usize;

    let Some(thislength) =
        crate::engine::safe_read::u32(ecx.wrapping_add(lengthoffset)).map(|value| value as i64)
    else {
        return;
    };

    let strptr = ecx.wrapping_add(stroffset);
    let slen = { crate::engine::safe_read::c_string(strptr, MAX_STR).len() as i64 };
    let lastslen = LASTSLEN.load(Ordering::Relaxed) as i64;

    if lastslen != 0 && lastslen != slen && thislength == slen {
        return;
    }
    LASTSLEN.store(slen as i32, Ordering::Relaxed);
    let mut lastlength = LASTLENGTH.load(Ordering::Relaxed) as i64;

    if lastlength == thislength {
        return;
    }

    if lastlength > thislength {
        lastlength = 0;
    }
    let len = (thislength - lastlength) as usize;
    if len == 0 {
        return;
    }

    let from = strptr.wrapping_add(lastlength as usize);
    let Some(out) = crate::engine::safe_read::bytes(from, len) else {
        return;
    };
    buffer.assign_bytes(&out);
    LASTLENGTH.store(thislength as i32, Ordering::Relaxed);
}

fn e_erekiteru_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    new_line_char_to_space_a(buffer);
}

impl HookConfig {
    pub fn e_erekiteru() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "e_Erekiteru",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(e_erekiteru_filter),
            text_fun: Some(e_erekiteru_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ErekiteruAdapter;

impl ErekiteruAdapter {
    pub const fn name(self) -> &'static str {
        "e_Erekiteru"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = GATE_FILES.iter().map(|p| FileEvidence::parse(p)).collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(SIG);
        let len_pat = BytePattern::must_parse(LEN_SIG);
        let str_pat = BytePattern::must_parse(STR_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(offset) = pat.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };

            let Some(func) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE) else {
                continue;
            };

            let win_start = func.saturating_sub(range.base).min(range.bytes.len());
            let win_end = (func + SUB_WINDOW)
                .saturating_sub(range.base)
                .min(range.bytes.len());
            if win_start >= win_end {
                continue;
            }
            let window = &range.bytes[win_start..win_end];
            let Some(len_rel) = len_pat.find(window) else {
                continue;
            };
            let Some(str_rel) = str_pat.find(window) else {
                continue;
            };
            if len_rel + 6 > window.len() || str_rel + 4 > window.len() {
                continue;
            }

            let lengthoffset = i32::from_le_bytes(
                window[len_rel + 2..len_rel + 6]
                    .try_into()
                    .expect("4-byte length displacement"),
            );

            let stroffset = window[str_rel + 3];
            LENGTH_OFFSET.store(lengthoffset, Ordering::Relaxed);
            STR_OFFSET.store(stroffset, Ordering::Relaxed);
            return DiscoveryResult::Found(vec![HookCandidate {
                address: func,
                config: HookConfig::e_erekiteru(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ErekiteruAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/e_erekiteru.rs"]
mod tests;
