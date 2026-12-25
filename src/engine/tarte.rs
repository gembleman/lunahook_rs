use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{
    find_enclosing_aligned_function, find_iat_call_or_mov_all, find_import_entry,
    find_xref_reverse_checkcallop, main_module_base,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::discovery::BytePattern;
use crate::params::HookType;

pub const ARCHIVE_FILE: &str = "caf/script.caf";

pub const SJIS_LEAD_CHECK: &str = "3c 81";

impl HookConfig {
    pub fn tarte_primary() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Tarte",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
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

    pub fn tarte_secondary() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Tarte",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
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
pub struct TarteAdapter;

impl TarteAdapter {
    pub const fn name(self) -> &'static str {
        "Tarte"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::File(ARCHIVE_FILE), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_iat(input, None)
    }

    pub fn discover_with_iat(
        self,
        input: &dyn ScanInput,
        iat_get_glyph_outline_a: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let Some(iat_target) = iat_get_glyph_outline_a else {
            return DiscoveryResult::NoMatch;
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(iat_target) = find_import_entry(main_ranges, module_base, iat_target) else {
            return DiscoveryResult::NoMatch;
        };

        let lead_pat = BytePattern::must_parse(SJIS_LEAD_CHECK);

        for range in input.ranges() {
            let iat_callers = find_iat_call_or_mov_all(range, iat_target);
            for call_addr in iat_callers {
                let Some(func_addr) = find_enclosing_aligned_function(range, call_addr, 0x1000)
                else {
                    continue;
                };

                let scan_start = func_addr.saturating_sub(0x1000);
                let scan_end = func_addr.saturating_add(0x1000);
                let xrefs =
                    find_xref_reverse_checkcallop(range, func_addr, scan_start, scan_end, 0xe8);

                for addrx in xrefs {
                    let Some(addrx1) = find_enclosing_aligned_function(range, addrx, 0x1000) else {
                        continue;
                    };

                    if addrx <= addrx1 {
                        continue;
                    }

                    let rel_start = addrx1.saturating_sub(range.base);
                    let rel_end = addrx.saturating_sub(range.base);
                    if rel_end > range.bytes.len() || rel_start >= rel_end {
                        continue;
                    }

                    let sub_bytes = &range.bytes[rel_start..rel_end];
                    if lead_pat.find(sub_bytes).is_none() {
                        continue;
                    }

                    let mut candidates = vec![HookCandidate {
                        address: addrx1,
                        config: HookConfig::tarte_primary(),
                    }];

                    let sub_scan_start = addrx1.saturating_sub(0x1000);
                    let sub_scan_end = addrx1.saturating_add(0x1000);
                    let xrefs1 = find_xref_reverse_checkcallop(
                        range,
                        addrx1,
                        sub_scan_start,
                        sub_scan_end,
                        0xe8,
                    );
                    for addrx11 in xrefs1 {
                        if let Some(addrx12) =
                            find_enclosing_aligned_function(range, addrx11, 0x1000)
                            && addrx11.saturating_sub(addrx12) < 0x30
                        {
                            candidates.push(HookCandidate {
                                address: addrx12,
                                config: HookConfig::tarte_secondary(),
                            });
                        }
                    }

                    return DiscoveryResult::Found(candidates);
                }
            }
        }

        DiscoveryResult::NoMatch
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/tarte.rs"]
mod tests;
