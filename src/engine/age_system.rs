use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_iat_call_or_mov, find_import_entry,
    find_xref_reverse_checkcallop, main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const FILE_EVIDENCE: [&str; 4] = ["Agrd.pac", "vic.pac", "se.pac", "mus.pac"];

pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

const MBS_NEXTC_SIG: &str =
    "8B 4C 24 04 33 D2 0F B6 01 F6 80 ?? ?? ?? ?? 04 74 06 C1 E0 08 8B D0 41 0F B6 01 03 C2 C3";

const XREF_WINDOW: usize = 0x1000;

fn enclosing_in_ranges(input: &dyn ScanInput, addr: usize) -> Option<usize> {
    input
        .ranges()
        .iter()
        .filter(|r| r.executable)
        .find(|r| addr >= r.base && addr < r.base + r.bytes.len())
        .and_then(|r| find_enclosing_aligned_function(r, addr, MAX_FUNCTION_SIZE))
}

fn find_x(input: &dyn ScanInput, glyph: Option<usize>) -> Option<usize> {
    let glyph_slot = glyph.and_then(|glyph| {
        let ranges = input.readable_main_ranges();
        let module_base = main_module_base(ranges)?;
        find_import_entry(ranges, module_base, glyph)
    });
    if let Some(glyph_slot) = glyph_slot {
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(addr) = find_iat_call_or_mov(range, glyph_slot, Some(0x1d)) {
                return Some(addr);
            }
        }
    }
    let sig = BytePattern::must_parse(MBS_NEXTC_SIG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = sig.find(&range.bytes) else {
            continue;
        };
        let Some(addr) = range.base.checked_add(offset) else {
            continue;
        };

        let mut xrefs: Vec<usize> = Vec::new();
        for r in input.ranges().iter().filter(|r| r.executable).rev() {
            xrefs.append(&mut find_xref_reverse_checkcallop(
                r,
                addr,
                r.base,
                r.base + r.bytes.len(),
                0xe8,
            ));
        }

        if xrefs.len() == 2 {
            return Some(xrefs[1]);
        }
        return None;
    }
    None
}

impl HookConfig {
    fn age_system() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AGE_System",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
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
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AgeSystemAdapter;

impl AgeSystemAdapter {
    pub const fn name(self) -> &'static str {
        "AGE_System"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files: Vec<FileEvidence> = FILE_EVIDENCE
            .iter()
            .map(|p| FileEvidence::parse(p))
            .collect();
        if check_file_all(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        glyph: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let Some(x) = find_x(input, glyph) else {
            return DiscoveryResult::NoMatch;
        };

        let Some(encl) = enclosing_in_ranges(input, x) else {
            return DiscoveryResult::NoMatch;
        };

        let mut callers: Vec<usize> = Vec::new();
        for r in input.ranges().iter().filter(|r| r.executable) {
            callers.append(&mut find_xref_reverse_checkcallop(
                r,
                encl,
                encl.saturating_sub(XREF_WINDOW),
                encl.saturating_add(XREF_WINDOW),
                0xe8,
            ));
        }
        if callers.len() != 1 {
            return DiscoveryResult::NoMatch;
        }

        let Some(caller_encl) = enclosing_in_ranges(input, callers[0]) else {
            return DiscoveryResult::NoMatch;
        };
        DiscoveryResult::Found(vec![HookCandidate {
            address: caller_encl,
            config: HookConfig::age_system(),
        }])
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/age_system.rs"]
mod tests;
