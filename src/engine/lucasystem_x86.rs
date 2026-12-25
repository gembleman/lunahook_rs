use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, char_map_bytes, string_filter_bytes, string_replacer_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;
use crate::text::TextReadOptions;

pub const LUCASYSTEM_X86_SIG1: &str = "CC E9 ?? ?? ?? ?? 56 57 8B 7C 24 20 8B D8 8B 07";

pub const LUCASYSTEM_X86_SIG2: &str = "CC 83 EC 0C 53 55 56";

pub const IGSCRIPT1_SIG: &str =
    "81 F9 00 01 00 00 72 ?? 83 3D ?? ?? ?? ?? 00 74 ?? 57 56 83 E7 0F 83 E6 0F 3B FE";

const FUNCSTART: &[u8] = &[0x55, 0x8b, 0xec, 0x57, 0x56];

fn collapse_double_spaces(bytes: &mut Vec<u8>) {
    let mut out = Vec::with_capacity(bytes.len());
    let mut pending_space = false;
    for &b in bytes.iter() {
        if b == b' ' {
            if pending_space {
                continue;
            }
            pending_space = true;
        } else {
            pending_space = false;
        }
        out.push(b);
    }
    *bytes = out;
}

pub fn luca_system_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"\x81\x43");
    string_replacer_bytes(buffer, b"\x81\x44", b" ");
    char_map_bytes(
        buffer,
        &[
            (0xA5, b' '),
            (0xA2, b'<'),
            (0xA3, b'>'),
            (0xA1, b'"'),
            (0xA4, b'\''),
            (0xA7, 0xE0),
            (0xA8, 0xE8),
            (0xA9, 0xE9),
            (0xAA, 0xEB),
            (0xB0, b'-'),
            (0xBB, b' '),
        ],
    );
    let mut bytes = buffer.as_bytes().to_vec();
    collapse_double_spaces(&mut bytes);
    let bytes = re_sub_bytes(&bytes, r"<(.*?)<(.*?)>", "$1");
    buffer.assign_bytes(&bytes);
}

pub fn luca_system_filter1(buffer: &mut FilterBuffer, hp: &HookParam) {
    luca_system_filter(buffer, hp);
    string_replacer_bytes(buffer, b"\x82\xa1", b"\xa3\xac");
    string_replacer_bytes(buffer, b"\x82\xa3", b"\xa1\xa3");
    string_replacer_bytes(buffer, b"\x82\xa5", b"\xa1\xa2");
    string_replacer_bytes(buffer, b"\x83\x48", b"\xa1\xb1");
    string_replacer_bytes(buffer, b"\x83\x44", b"\xa3\xbf");
    string_replacer_bytes(buffer, b"\x83\x42", b"\xa3\xa1");
    string_replacer_bytes(buffer, b"\x82\xa7", b"\xa1\xb9");
    string_replacer_bytes(buffer, b"\x82\xc1", b"\xa1\xb7");
    string_replacer_bytes(buffer, b"\x83\x46", b"\xa1\xaf");
}

fn special_hook_igi_body(context: &HookContext, buffer: &mut FilterBuffer, arg: usize) {
    let src = unsafe { context.read_stack_slot(arg) }.unwrap_or(0);
    let size = unsafe { context.read_stack_slot(arg + 1) }.unwrap_or(0);
    if src == 0 {
        return;
    }

    let text = crate::engine::safe_read::c_string(src, 16 * 1024);
    let len = text.len();
    if len <= 2 || size == 0 || len >= size {
        return;
    }
    let Some(size_minus_4) = size.checked_sub(4) else {
        return;
    };
    if len < size_minus_4 {
        return;
    }
    buffer.assign_bytes(&text);
}

pub fn special_hook_igi_2(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    special_hook_igi_body(context, buffer, 2);
}

pub fn special_hook_igi_5(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    special_hook_igi_body(context, buffer, 5);
}

impl HookConfig {
    pub fn lucasystem_x86() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "LucaSystem",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(16 * 1024),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 4,
            },
            split: None,
            filter: Some(luca_system_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn igscript1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "LucaSystem",
            hook_type: HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(luca_system_filter),
            text_fun: Some(special_hook_igi_2),
            line_separator: &[],
        }
    }

    pub fn igscript1_chs() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "LucaSystem_chs",
            hook_type: HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(luca_system_filter1),
            text_fun: Some(special_hook_igi_5),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LucaSystem32Adapter;

impl LucaSystem32Adapter {
    pub const fn name(self) -> &'static str {
        "LucaSystem"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("Script.dll").matches_any(input)
                && FileEvidence::parse("*.iga").matches_any(input)
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let has_script = FileEvidence::parse("Script.dll").matches_any(input);
        let has_iga = FileEvidence::parse("*.iga").matches_any(input);

        if has_script && has_iga {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = self.igscript1(input);
        candidates.extend(self.insert_luca_system_hook(input));

        DiscoveryResult::from_candidates(candidates)
    }

    fn igscript1(self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat = BytePattern::must_parse(IGSCRIPT1_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(fn_addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|addr| find_enclosing_aligned_function(range, addr, 0x100))
                else {
                    continue;
                };
                candidates.push(HookCandidate {
                    address: fn_addr,
                    config: HookConfig::igscript1(),
                });

                let head = fn_addr - range.base;
                if range.bytes.get(head..head + 5) == Some(FUNCSTART) {
                    candidates.push(HookCandidate {
                        address: fn_addr + 5,
                        config: HookConfig::igscript1_chs(),
                    });
                }
            }
        }
        candidates
    }

    fn insert_luca_system_hook(self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut candidates = Vec::new();
        let pat1 = BytePattern::must_parse(LUCASYSTEM_X86_SIG1);
        let pat2 = BytePattern::must_parse(LUCASYSTEM_X86_SIG2);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat1.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + 1) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::lucasystem_x86(),
                    });
                }
            }

            for offset in pat2.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + 1) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::lucasystem_x86(),
                    });
                }
            }
        }
        candidates
    }
}

super::impl_engine_adapter!(LucaSystem32Adapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/lucasystem_x86.rs"]
mod tests;
