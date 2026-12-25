use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_iat_call_or_mov, find_import_entry,
    find_xref_reverse_checkcallop, main_module_base, reverse_find_in_range,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

const FILE_EVIDENCE: &str = "*.pak";

const RESOURCE_EVIDENCE: &str = "(C) Ｈ℃";

pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

const MARKER: &str = "B8 68 24 00 00";

const MARKER_RANGE: usize = 0x100;

const EMBED_SIG: &str = "8A 03 3C 7C 0F 84 ?? ?? ?? ?? 3C 80 72 0B 83 C6 02 83 C3 02 E9 ?? ?? ?? ?? 3C 5C 0F 85 ?? ?? ?? ?? 8A 43 01 83 C3 01 83 C6 01 3C 31";

impl HookConfig {
    fn h_do_c_nomal() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "H_do_C",
            hook_type: HookType::USING_CHAR | HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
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

    fn h_do_c_embed() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "H_do_C",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[b'|' as u16, b'|' as u16],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HDoCAdapter;

impl HDoCAdapter {
    pub const fn name(self) -> &'static str {
        "H_do_C"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse(FILE_EVIDENCE).matches_any(input)
            && super::check::resource_contains(input, RESOURCE_EVIDENCE)
        {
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
        let mut candidates = Vec::new();
        candidates.extend(self.embed_in_ranges(input));
        candidates.extend(self.nomal_in_ranges(input, glyph));
        DiscoveryResult::from_candidates(candidates)
    }

    fn embed_in_ranges(&self, input: &dyn ScanInput) -> Vec<HookCandidate> {
        let sig = BytePattern::must_parse(EMBED_SIG);
        let mut out = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in sig.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };

                let Some(faddr) = find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                out.push(HookCandidate {
                    address: faddr,
                    config: HookConfig::h_do_c_embed(),
                });
            }
        }
        out
    }

    fn nomal_in_ranges(&self, input: &dyn ScanInput, glyph: Option<usize>) -> Vec<HookCandidate> {
        let Some(glyph) = glyph else {
            return Vec::new();
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return Vec::new();
        };
        let Some(slot) = find_import_entry(main_ranges, module_base, glyph) else {
            return Vec::new();
        };
        let marker = BytePattern::must_parse(MARKER);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(call) = find_iat_call_or_mov(range, slot, Some(0x11)) else {
                continue;
            };

            let Some(addr) = reverse_find_in_range(&marker, range, call, MARKER_RANGE) else {
                continue;
            };

            let range_end = range.base + range.bytes.len();
            let mut as_ = find_xref_reverse_checkcallop(range, addr, range.base, range_end, 0xe8);
            as_.retain(|x| *x != 0);
            if as_.len() != 2 {
                continue;
            }

            let f0 = find_enclosing_aligned_function(range, as_[0], MAX_FUNCTION_SIZE);
            let f1 = find_enclosing_aligned_function(range, as_[1], MAX_FUNCTION_SIZE);
            let (Some(as0), Some(as1)) = (f0, f1) else {
                continue;
            };
            if as0 != as1 {
                continue;
            }
            return vec![HookCandidate {
                address: as0,
                config: HookConfig::h_do_c_nomal(),
            }];
        }
        Vec::new()
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/h_do_c.rs"]
mod tests;
