use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_push_imm32_in_range,
    find_xref_reverse_checkcallop,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils::{re_sub_ansi, re_sub_bytes};
use crate::text::TextReadOptions;

const GATE_FILES: &[&str] = &[
    "scene.db",
    "script.axr",
    "se.axr",
    "system.db",
    "user.db",
    "koe.axr",
    "cg.axr",
    "bgm.axr",
];

const SQL_PROBE: &str = "select name,voiceBase,soundMode from envCharacter where name=?;";

const TEXT_SIG: &str = "8A C8 83 F1 20 83 C1 5F 81 E1 FF 00 00 00 83 F9 3C 0F ?? ?? ?? ?? ?? 3C 5C";

pub fn aromar_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let mut s = re_sub_ansi(buffer.as_bytes(), hp, r"\\\w", None);
    s = re_sub_bytes(&s, r"%.*?%", "");
    buffer.assign_bytes(&s);
}

impl HookConfig {
    fn aroma_name() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AromarieName",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_OVERWRITE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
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

    fn aroma_text() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AromarieText",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(aromar_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AromarieAdapter;

impl AromarieAdapter {
    pub const fn name(self) -> &'static str {
        "Aromarie"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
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

    fn resolve_xref_caller(range: &ScanRange, addr: usize) -> Option<usize> {
        let xrefs = find_xref_reverse_checkcallop(
            range,
            addr,
            range.base,
            range.base + range.bytes.len(),
            0xe8,
        );
        let last = *xrefs.last()?;
        find_enclosing_aligned_function(range, last, MAX_FUNCTION_SIZE)
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let text_pat = BytePattern::must_parse(TEXT_SIG);
        let sql_probe =
            BytePattern::from_bytes_mask(SQL_PROBE.as_bytes(), &vec![u8::MAX; SQL_PROBE.len()])
                .expect("SQL probe pattern matches its length");
        for range in input.ranges().iter().filter(|r| r.executable) {
            let name_hook = (|| {
                sql_probe.find(&range.bytes)?;

                let sql_offset = sql_probe.find(&range.bytes)?;
                let sql_addr = range.base.checked_add(sql_offset)?;
                let push = find_push_imm32_in_range(
                    range,
                    sql_addr,
                    range.base,
                    range.base + range.bytes.len(),
                )?;

                let addr = find_enclosing_aligned_function(range, push, MAX_FUNCTION_SIZE)?;

                let addr = Self::resolve_xref_caller(range, addr)?;
                Some(HookCandidate {
                    address: addr,
                    config: HookConfig::aroma_name(),
                })
            })();

            let text_hook = (|| {
                let offset = text_pat.find(&range.bytes)?;
                let check = range.base.checked_add(offset)?;
                let addr = find_enclosing_aligned_function(range, check, MAX_FUNCTION_SIZE)?;
                let addr = Self::resolve_xref_caller(range, addr)?;
                Some(HookCandidate {
                    address: addr,
                    config: HookConfig::aroma_text(),
                })
            })();
            let mut candidates = Vec::new();
            if let Some(c) = name_hook {
                candidates.push(c);
            }
            if let Some(c) = text_hook {
                candidates.push(c);
            }
            if !candidates.is_empty() {
                return DiscoveryResult::Found(candidates);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(AromarieAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/aromar.rs"]
mod tests;
