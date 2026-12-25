use std::sync::atomic::{AtomicU8, Ordering};

use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::pipeline::extract_without_text_fun;
use super::scan::{
    CALLER_SEARCH_SIZE, MEMORY_PADDING_OFFSET, find_call_address, find_caller_address_after_int3,
    find_last_caller_address_after_int3,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::install::ProcessMemoryReader;
use crate::params::{HookParam, HookType};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

const XX: u8 = 0x11;

pub const EVIDENCE: &str = "Bootup.dat";

pub const TEXTOUTW_SYMBOL: &str = "TextOutW";
pub const TEXTOUTA_SYMBOL: &str = "TextOutA";
pub const TEXTOUT_MODULE: &str = "gdi32.dll";

pub const GCHARABCWIDTHSW_SYMBOL: &str = "GetCharABCWidthsW";
pub const GCHARABCWIDTHSW_MODULE: &str = "gdi32.dll";

pub const LSTRLENW_SYMBOL: &str = "lstrlenW";
pub const LSTRLENW_MODULE: &str = "user32.dll";

const DAYLIGHT_CHECK: &[u8] = &[
    0x83, 0xec, 0x14, 0x53, 0x56, 0x8b, 0xf0, 0x8b, 0x5e, XX, 0x66, 0x39, 0x0b, 0x74, XX,
];

fn pattern(bytes: &[u8]) -> crate::discovery::BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    crate::discovery::BytePattern::from_bytes_mask(bytes, &mask)
        .expect("Bootup signature is a non-empty pattern")
}

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}

pub fn bootup_daylight_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"\x81\x40");
}

impl HookConfig {
    pub fn bootup_daylight(widechar: bool) -> Self {
        Self {
            architecture: Architecture::X86,
            name: if widechar { "BootupW" } else { "BootupA" },
            hook_type: {
                let mut flags = HookType::USING_CHAR.union(HookType::NO_CONTEXT);
                if widechar {
                    flags |= HookType::CODEC_UTF16;
                } else {
                    flags |= HookType::CODEC_ANSI_BE;
                }
                flags
            },
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: if widechar {
                    SourceEncoding::Utf16
                } else {
                    SourceEncoding::Ansi { codepage: 0 }
                },
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                indirect: Some(0),
            }),
            filter: Some(bootup_daylight_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn bootup_gdi(widechar: bool) -> Self {
        Self {
            text_fun: Some(bootup_gdi_text_fun),
            ..bootup_gdi_old_config(widechar)
        }
    }

    pub fn bootup_lstr_wide() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "BootupLstrW",
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF16),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

static BOOTUP_GDI_MODE: AtomicU8 = AtomicU8::new(0);

const BOOTUP_GDI_MODE_UNDECIDED: u8 = 0;
const BOOTUP_GDI_MODE_OLD: u8 = 1;
const BOOTUP_GDI_MODE_NEW: u8 = 2;

fn bootup_gdi_old_config(widechar: bool) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: if widechar { "BootupW" } else { "BootupA" },
        hook_type: {
            let mut flags = HookType::USING_CHAR.union(HookType::NO_CONTEXT);
            if widechar {
                flags |= HookType::CODEC_UTF16;
            } else {
                flags |= HookType::CODEC_ANSI_BE;
            }
            flags
        },
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
            if widechar {
                SourceEncoding::Utf16
            } else {
                SourceEncoding::Ansi { codepage: 0 }
            },
            Indirection::Direct,
        ),
        split: Some(SplitSpec {
            source: if widechar {
                ExtractionSource::Register(Register::Edx)
            } else {
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
            },
            indirect: None,
        }),
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn bootup_gdi_new_config(widechar: bool) -> HookConfig {
    let base = bootup_gdi_old_config(widechar);
    HookConfig {
        hook_type: base.hook_type | HookType::DATA_INDIRECT,
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
            if widechar {
                SourceEncoding::Utf16
            } else {
                SourceEncoding::Ansi { codepage: 0 }
            },
            Indirection::Indirect { index: 0 },
        ),
        split: Some(SplitSpec {
            source: ExtractionSource::Register(Register::Ebx),
            indirect: None,
        }),
        ..base
    }
}

pub fn bootup_gdi_text_fun(
    context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let widechar = hp.flags.contains(HookType::CODEC_UTF16);

    let mut mode = BOOTUP_GDI_MODE.load(Ordering::Acquire);
    if mode == BOOTUP_GDI_MODE_UNDECIDED {
        let arg2 = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
        let is_new_game = (arg2 & 0xffff_0000) != 0;
        mode = if is_new_game {
            BOOTUP_GDI_MODE_NEW
        } else {
            BOOTUP_GDI_MODE_OLD
        };
        BOOTUP_GDI_MODE.store(mode, Ordering::Release);
        return;
    }

    let resolved = if mode == BOOTUP_GDI_MODE_NEW {
        bootup_gdi_new_config(widechar)
    } else {
        bootup_gdi_old_config(widechar)
    };
    let Some(resolved_hp) = resolved.hook_param(hp.address) else {
        return;
    };
    if let Ok((resolved_buffer, resolved_split)) =
        extract_without_text_fun(&resolved, &resolved_hp, context, &ProcessMemoryReader)
    {
        *buffer = resolved_buffer;
        *split = resolved_split;
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BootupAdapter;

impl BootupAdapter {
    pub const fn name(self) -> &'static str {
        "Bootup"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file(EVIDENCE)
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
        textout_w: Option<usize>,
        textout_a: Option<usize>,
        gchar_abc_widths_w: Option<usize>,
        lstrlen_w: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        super::config::run_all_strategies(vec![
            Box::new(move || self.insert_bootup_gdi_hook(input, textout_w, textout_a))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || self.insert_bootup_lstr_hook(input, gchar_abc_widths_w, lstrlen_w))
                as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }

    fn insert_bootup_gdi_hook(
        &self,
        input: &dyn ScanInput,
        textout_w: Option<usize>,
        textout_a: Option<usize>,
    ) -> DiscoveryResult {
        let attempts: [(Option<usize>, bool); 2] = [(textout_w, true), (textout_a, false)];
        for (func, widechar) in attempts {
            let Some(func) = func else { continue };
            for range in executable_ranges(input) {
                let Some(addr) = find_caller_address_after_int3(
                    (range, input.readable_main_ranges()),
                    Architecture::X86,
                    func,
                    CALLER_SEARCH_SIZE,
                    MEMORY_PADDING_OFFSET,
                ) else {
                    continue;
                };

                let Some(start) = addr.checked_sub(range.base) else {
                    continue;
                };
                let Some(end) = start.checked_add(DAYLIGHT_CHECK.len()) else {
                    continue;
                };
                let daylight = end <= range.bytes.len()
                    && pattern(DAYLIGHT_CHECK).matches(&range.bytes[start..end]);
                if daylight {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: addr,
                        config: HookConfig::bootup_daylight(widechar),
                    }]);
                }

                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::bootup_gdi(widechar),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn insert_bootup_lstr_hook(
        &self,
        input: &dyn ScanInput,
        gchar_abc_widths_w: Option<usize>,
        lstrlen_w: Option<usize>,
    ) -> DiscoveryResult {
        let (gchar, lstr) = match (gchar_abc_widths_w, lstrlen_w) {
            (Some(gchar), Some(lstrlen)) => (gchar, lstrlen),
            _ => return DiscoveryResult::NoMatch,
        };
        for range in executable_ranges(input) {
            let Some(caller) = find_last_caller_address_after_int3(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                gchar,
                CALLER_SEARCH_SIZE,
                MEMORY_PADDING_OFFSET,
            ) else {
                continue;
            };
            let Some(offset) = caller.checked_sub(range.base) else {
                continue;
            };
            let Some(address) = find_call_address(
                (range, input.readable_main_ranges()),
                Architecture::X86,
                lstr,
                offset,
                0,
            ) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::bootup_lstr_wide(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/bootup.rs"]
mod tests;
