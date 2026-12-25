use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{find_call_and_entry_rel, find_call_or_jmp_abs, find_funcstart};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

pub const EVIDENCE: &[&str] = &["*.mbl", "*.med"];

pub const MBL_GLOB: &str = "*.mbl";

pub const MED_GLOB: &str = "*.med";

pub const EXTTEXTOUT_SYMBOL: &str = "ExtTextOutA";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";
pub const GDI_MODULE: &str = "gdi32.dll";

pub const FUN_ENTRY_SIG: u32 = 0xec8b55;

pub const MED_SIG: [u8; 20] = [
    0x81, 0x90, 0x82, 0x4f, 0x00, 0x81, 0x90, 0x82, 0x50, 0x00, 0x81, 0x90, 0x82, 0x51, 0x00, 0x81,
    0x90, 0x82, 0x52, 0x00,
];

const FUNCSTART_RANGE: usize = 0x100;

const CMP_8175: u32 = 0x8175;

const CALL_WINDOW: usize = 0x100;

impl HookConfig {
    pub fn mbl_furigana() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "MBL-Furigana",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn mbl() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "MBL",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(super::config::SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn med_string() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "MED",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn med_char() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "MED",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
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

pub type DiscoveryResult = crate::engine::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MblmedAdapter;

impl MblmedAdapter {
    pub const fn name(self) -> &'static str {
        "MBLMED"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        has_mbl: bool,
        has_med: bool,
        ext_text_out: Option<usize>,
        glyph: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();

        if has_mbl {
            candidates.extend(insert_mbl_hook(input, ext_text_out, glyph));
        }

        if has_med {
            if let Some(candidate) = h1(input) {
                candidates.push(candidate);
            } else if let Some(candidate) = insert_med_hook(input) {
                candidates.push(candidate);
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

fn mbl_entry(input: &dyn ScanInput, fun: usize) -> Option<usize> {
    for range in input.ranges() {
        let Some(call_site) =
            find_call_or_jmp_abs((range, input.readable_main_ranges()), fun, true)
        else {
            continue;
        };

        if let Some(entry) =
            find_call_and_entry_rel(range, Architecture::X86, call_site, FUN_ENTRY_SIG)
        {
            return Some(entry);
        }
    }
    None
}

fn insert_mbl_hook(
    input: &dyn ScanInput,
    ext_text_out: Option<usize>,
    glyph: Option<usize>,
) -> Vec<HookCandidate> {
    let mut out = Vec::new();
    if let Some(addr) = ext_text_out.and_then(|fun| mbl_entry(input, fun)) {
        out.push(HookCandidate {
            address: addr,
            config: HookConfig::mbl_furigana(),
        });
    }
    if let Some(addr) = glyph.and_then(|fun| mbl_entry(input, fun)) {
        out.push(HookCandidate {
            address: addr,
            config: HookConfig::mbl(),
        });
    }
    out
}

fn h1(input: &dyn ScanInput) -> Option<HookCandidate> {
    let range = input.ranges().first()?;
    let sig_pattern = BytePattern::from_bytes_mask(&MED_SIG, &[u8::MAX; MED_SIG.len()])
        .expect("MED_SIG is 20 bytes");
    let asc_off = sig_pattern.scan(&range.bytes).into_iter().next()?;
    let asc_addr = range.base.checked_add(asc_off)?;

    let mut ba = [0x11u8; 5];
    ba[1..5].copy_from_slice(&(asc_addr as u32).to_le_bytes());
    let ba_pattern = BytePattern::from_bytes_mask(&ba, &[0, u8::MAX, u8::MAX, u8::MAX, u8::MAX])
        .expect("BA probe is 5 bytes");
    let push_off = ba_pattern.scan(&range.bytes).into_iter().next()?;

    let addr = find_funcstart(range, range.base.checked_add(push_off)?, FUNCSTART_RANGE)?;
    Some(HookCandidate {
        address: addr,
        config: HookConfig::med_string(),
    })
}

fn insert_med_hook(input: &dyn ScanInput) -> Option<HookCandidate> {
    for range in input.ranges() {
        if let Some(candidate) = insert_med_hook_in_range(range) {
            return Some(candidate);
        }
    }
    None
}

fn insert_med_hook_in_range(range: &ScanRange) -> Option<HookCandidate> {
    let bytes = &range.bytes;
    let len = bytes.len();
    let span_end = range.base.checked_add(len)?;

    let mut i = 0;
    while i + 4 < len {
        let value = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        if value == CMP_8175 {
            let window_end = (i + CALL_WINDOW).min(len);
            let mut j = i;
            while j < window_end {
                if bytes[j] == 0xe8 {
                    let Some(rel_bytes) = bytes.get(j + 1..j + 5) else {
                        j += 1;
                        continue;
                    };
                    let rel = u32::from_le_bytes([
                        rel_bytes[0],
                        rel_bytes[1],
                        rel_bytes[2],
                        rel_bytes[3],
                    ]);

                    let target = range
                        .base
                        .wrapping_add(j)
                        .wrapping_add(5)
                        .wrapping_add(rel as usize) as u32
                        as usize;

                    if target > range.base && target < span_end {
                        return Some(HookCandidate {
                            address: target,
                            config: HookConfig::med_char(),
                        });
                    }
                }
                j += 1;
            }
        }
        i += 1;
    }
    None
}
#[cfg(test)]
#[path = "../../tests/unit/engine/mblmed.rs"]
mod tests;
