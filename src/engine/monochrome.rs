use super::check::string_file_info_contains;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    find_enclosing_aligned_function, find_iat_call_or_mov, find_import_entry, main_module_base,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::stringutils;
use crate::text::TextReadOptions;
use std::sync::Mutex;

pub const GDI_MODULE: &str = "gdi32.dll";
pub const EXTTEXT_SYMBOL: &str = "GetTextExtentPoint32A";

const SIG: &str = "8B 4C 24 0C 57 85 C9 74 7A 56 53 8B D9 8B 74 24 14 F7 C6 03 00 00 00 8B 7C 24 10 75 07 C1 E9 02 75 6F EB 21 8A 06 46 88 07 47 49 74 25 84 C0 74 29 F7 C6 03 00 00 00 75 EB 8B D9 C1 E9 02 75 51 83 E3 03 74 0D 8A 06 46 88 07 47 84 C0 74 2F 4B 75 F3 8B 44 24 10 5B 5E 5F C3 F7 C7 03 00 00 00 74 12 88 07 47 49 0F 84 8A 00 00 00 F7 C7 03 00 00 00 75 EE 8B D9 C1 E9 02 75 6C 88 07 47 4B 75 FA 5B 5E 8B 44 24 08 5F C3 89 17 83 C7 04 49 74 AF BA FF FE FE 7E 8B 06 03 D0 83 F0 FF 33 C2 8B 16 83 C6 04 A9 00 01 01 81 74 DE 84 D2 74 2C 84 F6 74 1E F7 C2 00 00 FF 00 74 0C F7 C2 00 00 00 FF 75 C6 89 17 EB 18 81 E2 FF FF 00 00 89 17 EB 0E 81 E2 FF 00 00 00 89 17 EB 04 33 D2 89 17 83 C7 04 33 C0 49 74 0A 33 C0 89 07 83 C7 04 49 75 F8 83 E3 03 75 85 8B 44 24 10 5B 5E 5F C3";

fn all_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b < 0x80)
}

pub fn monochrome_h1_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let s = buffer.as_bytes();
    if all_ascii(s) {
        buffer.clear();
        return;
    }
    let last = LAST.lock().expect("Monochrome h1 filter mutex");
    if stringutils::end_with_bytes(last.as_slice(), s) {
        buffer.clear();
        return;
    }
    drop(last);
    *LAST.lock().expect("Monochrome h1 filter mutex") = s.to_vec();
}

pub fn monochrome_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let s = buffer.as_bytes();
    let last = LAST.lock().expect("Monochrome filter mutex");
    if *last == s {
        buffer.clear();
        return;
    }
    drop(last);
    *LAST.lock().expect("Monochrome filter mutex") = s.to_vec();
}

impl HookConfig {
    fn monochrome_h1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Monochrome",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(monochrome_h1_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    fn monochrome() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Monochrome",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(monochrome_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MonochromeAdapter;

impl MonochromeAdapter {
    pub const fn name(self) -> &'static str {
        "Monochrome"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if string_file_info_contains(input, "PANDA HOUSE")
            && string_file_info_contains(input, "Monochrome")
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        ext_text: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        if let Some(found) = self.h1_in_ranges(input) {
            return found;
        }
        let Some(ext_text) = ext_text else {
            return DiscoveryResult::NoMatch;
        };
        let main_ranges = input.readable_main_ranges();
        let Some(module_base) = main_module_base(main_ranges) else {
            return DiscoveryResult::NoMatch;
        };
        let Some(slot) = find_import_entry(main_ranges, module_base, ext_text) else {
            return DiscoveryResult::NoMatch;
        };
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(addr) = find_iat_call_or_mov(range, slot, None) else {
                continue;
            };

            let Some(faddr) = find_enclosing_aligned_function(range, addr, ENCLOSING_RANGE) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: faddr,
                config: HookConfig::monochrome(),
            }]);
        }
        DiscoveryResult::NoMatch
    }

    fn h1_in_ranges(&self, input: &dyn ScanInput) -> Option<DiscoveryResult> {
        let sig = BytePattern::must_parse(SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(off) = sig.find(&range.bytes) else {
                continue;
            };
            let Some(addr) = range.base.checked_add(off) else {
                continue;
            };
            return Some(DiscoveryResult::Found(vec![HookCandidate {
                address: addr,
                config: HookConfig::monochrome_h1(),
            }]));
        }
        None
    }
}

const ENCLOSING_RANGE: usize = 0x100;
#[cfg(test)]
#[path = "../../tests/unit/engine/monochrome.rs"]
mod tests;
