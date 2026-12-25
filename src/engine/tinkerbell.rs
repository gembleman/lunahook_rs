use std::sync::Mutex;

use super::check::{FileEvidence, check_file_all, check_file_any};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, char_filter_utf16, string_filter_utf16};
use crate::params::{HookParam, HookType};
use crate::stringutils::str_replace_utf16;
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

pub const EXT_TEXT_OUT_MODULE: &str = "gdi32.dll";
pub const EXT_TEXT_OUT_SYMBOL: &str = "ExtTextOutA";

const VALUE_SIG: &str = "41 81 00 00";

const TKBL_SIG: &str = "55 8b ec 83 ec 0c 53 56 8b f1 8b 5e 10 8b 4e 14 89 5d f4 89 4d fc 3b d9";

const TINKERBELL2_SIG: &str = "55 8b ec 53 8b 5d 08 56 8b f1 57 8b 4e 10 8b c1 f7 d0 3b c3";

const WENDYBELL_SIG: &str = "83 be ?? ?? ?? ?? 00 8b ?? ?? 0f 85 ?? ?? ?? ?? 83 be ?? ?? ?? ?? 00 0f 85 ?? ?? ?? ?? 83 be ?? ?? ?? ?? 00 0f 84 ?? ?? ?? ??";

const WENDYBELL_SIG2: &str =
    "8b 86 ?? ?? ?? ?? 6a 00 8b 80 ?? ?? ?? ?? 50 8b 08 ff 91 ?? ?? ?? ?? 8b 45 ?? 83 f8 08";

const TKBL_HEART_SEQUENCE: [u16; 4] = [0x26bc, 0x0065, 0x0025, 0xffff];

const ARCDAT_0_9: [&str; 10] = [
    "Arc00.dat",
    "Arc01.dat",
    "Arc02.dat",
    "Arc03.dat",
    "Arc04.dat",
    "Arc05.dat",
    "Arc06.dat",
    "Arc07.dat",
    "Arc08.dat",
    "Arc09.dat",
];

const DROPPED_MARK: u16 = 0x00fe;
const SKIP_SEGMENT_MARK: u16 = 0x00ff;

fn wendybell_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    const SEGMENT_HEADER_UNITS: usize = 3;
    const CONTROL_CHAR_LIMIT: u16 = 10;

    let mut wc: Vec<u16> = buffer.as_utf16().to_vec();

    let mut i = 0usize;
    while i + 1 < wc.len() {
        if wc[i] == SKIP_SEGMENT_MARK && wc[i + 1] == SKIP_SEGMENT_MARK {
            let len_field = wc.get(i + 2).copied().unwrap_or(0) as usize;
            let remove_end = (i + SEGMENT_HEADER_UNITS + len_field).min(wc.len());
            wc.drain(i..remove_end);
        } else {
            i += 1;
        }
    }

    wc.retain(|&unit| unit >= CONTROL_CHAR_LIMIT);

    let wc = str_replace_utf16(&wc, &[DROPPED_MARK], &[]);
    buffer.assign_utf16(&wc);
}

static TKBL_LAST: Mutex<Vec<u16>> = Mutex::new(Vec::new());

fn tkbl_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    string_filter_utf16(buffer, &TKBL_HEART_SEQUENCE);
    wendybell_filter(buffer, hp);

    let current = buffer.as_utf16().to_vec();
    let Ok(mut last) = TKBL_LAST.lock() else {
        return;
    };
    if *last == current {
        buffer.clear();
        return;
    }
    *last = current;
}

#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn tkbl2_sink(ch: u16, retaddr: usize) {
    let _ = (ch, retaddr);
    unsafe {
        core::arch::asm!(
            "nop",
            "nop",
            "nop",
            "nop",
            "nop",
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn tkbl2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_filter_utf16(buffer, DROPPED_MARK);
}

fn tkbl_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let ptr = context.ebx;
    #[cfg(target_arch = "x86_64")]
    let ptr = context.rbx;

    let ch = unsafe { context.read_stack_slot(1) }.unwrap_or(0) as u16;
    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);
    tkbl2_sink(ch, retaddr);

    let text = crate::engine::safe_read::wide_string(ptr, 4096);
    let has_open = text.contains(&0x3010);
    let has_close = text.contains(&0x3011);
    *split = Some(usize::from(has_open && has_close));
    buffer.assign_utf16(&text);
}

#[derive(Default)]
struct TinkerBell2State {
    cnt: i32,
    cntx: i32,
    cnt_valid: i32,
}

static TINKERBELL2_STATE: Mutex<TinkerBell2State> = Mutex::new(TinkerBell2State {
    cnt: 0,
    cntx: 0,
    cnt_valid: 0,
});

fn tinkerbell2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let Some(&wc) = buffer.as_utf16().first() else {
        return;
    };
    let wc_i32 = i32::from(wc);

    let Ok(mut state) = TINKERBELL2_STATE.lock() else {
        return;
    };

    let is_valid = match wc {
        DROPPED_MARK => false,
        SKIP_SEGMENT_MARK => {
            state.cnt += 1;
            false
        }
        _ => {
            if state.cntx == 0 && state.cnt != 0 {
                state.cntx = wc_i32 * 2;
                state.cnt -= 1;
                false
            } else if state.cntx != 0 && state.cnt == 1 {
                state.cntx -= 1;
                false
            } else if state.cntx != 0 && state.cnt == 0 {
                state.cntx -= 1;
                state.cntx % 2 != 0
            } else {
                true
            }
        }
    };

    if !is_valid || state.cnt_valid + 1 == wc_i32 {
        buffer.clear();
        state.cnt_valid = 0;
    } else {
        state.cnt_valid += 1;
    }
}

impl HookConfig {
    pub fn tinkerbell_eax() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TinkerBell",
            hook_type: HookType::NO_CONTEXT | HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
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

    pub fn tinkerbell_computed(offset: i32) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TinkerBell",
            hook_type: HookType::NO_CONTEXT | HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::BaseOffset(offset),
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

    pub fn tinkerbellold() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TinkerBellold",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn tkbl() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "tkbl",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ebx),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(tkbl_filter),
            text_fun: Some(tkbl_text_fun),
            line_separator: &[],
        }
    }

    pub fn tkbl2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "tkbl2",
            hook_type: HookType::USING_CHAR | HookType::CODEC_UTF16 | HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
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
                indirect: None,
            }),
            filter: Some(tkbl2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn tinkerbell2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TinkerBell2",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_CHAR | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(tinkerbell2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn wendybell(register: Register) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "WendyBell",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(register),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(wendybell_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TinkerBellAdapter;

impl TinkerBellAdapter {
    pub const fn name(self) -> &'static str {
        "TinkerBell"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let files: Vec<FileEvidence> = ARCDAT_0_9.iter().map(|p| FileEvidence::parse(p)).collect();
        if check_file_any(input, &files) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn discover_insert_tinkerbell_hook(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let pat = BytePattern::must_parse(VALUE_SIG);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };

                if offset < 2 {
                    continue;
                }
                let prior = range.bytes[offset - 1];
                if prior == 0x3d || prior == 0x2d {
                    let address = addr - 1;
                    candidates.push(HookCandidate {
                        address,
                        config: HookConfig::tinkerbell_eax(),
                    });
                    continue;
                }
                if range.bytes[offset - 2] == 0x81 {
                    let modrm = prior;
                    let group = modrm & 0xf8;
                    if group == 0xf8 || group == 0xe8 {
                        let address = addr - 2;
                        let computed = -8i32 - i32::from(modrm & 7) * 4;
                        candidates.push(HookCandidate {
                            address,
                            config: HookConfig::tinkerbell_computed(computed),
                        });
                    }
                }
            }
        }
        candidates
    }

    fn discover_tkbl(input: &dyn ScanInput) -> Option<Vec<HookCandidate>> {
        let pat = BytePattern::must_parse(TKBL_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let Some(&offset) = pat.scan(&range.bytes).first() else {
                continue;
            };
            let Some(address) = range.base.checked_add(offset) else {
                continue;
            };
            return Some(vec![
                HookCandidate {
                    address,
                    config: HookConfig::tkbl(),
                },
                HookCandidate {
                    address: tkbl2_sink as *const () as usize,
                    config: HookConfig::tkbl2(),
                },
            ]);
        }
        None
    }

    fn discover_tinkerbell2(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let pat = BytePattern::must_parse(TINKERBELL2_SIG);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(address) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address,
                        config: HookConfig::tinkerbell2(),
                    });
                }
            }
        }
        candidates
    }

    const PUSH_ZERO_OFFSET: usize = 6;
    const PUSH_ZERO_OPCODE: u16 = 0x006a;

    fn scan_wendybell_pattern(input: &dyn ScanInput, sig: &str) -> Vec<(usize, Option<u16>)> {
        let pat = BytePattern::must_parse(sig);
        let mut out = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                let Some(address) = range.base.checked_add(offset) else {
                    continue;
                };
                let word_at_plus6 = range
                    .bytes
                    .get(offset + Self::PUSH_ZERO_OFFSET..offset + Self::PUSH_ZERO_OFFSET + 2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]));
                out.push((address, word_at_plus6));
            }
        }
        out
    }

    fn discover_wendybell(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut matches = Self::scan_wendybell_pattern(input, WENDYBELL_SIG);
        matches.extend(Self::scan_wendybell_pattern(input, WENDYBELL_SIG2));

        let mut candidates = Vec::new();
        for (address, word_at_plus6) in matches {
            candidates.push(HookCandidate {
                address,
                config: HookConfig::wendybell(Register::Ebx),
            });
            if word_at_plus6 == Some(Self::PUSH_ZERO_OPCODE)
                && let Some(edx_address) = address.checked_add(Self::PUSH_ZERO_OFFSET)
            {
                candidates.push(HookCandidate {
                    address: edx_address,
                    config: HookConfig::wendybell(Register::Edx),
                });
            }
        }
        candidates
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let primary = Self::discover_insert_tinkerbell_hook(input);
        if !primary.is_empty() {
            return DiscoveryResult::Found(primary);
        }

        if let Some(candidates) = Self::discover_tkbl(input) {
            return DiscoveryResult::Found(candidates);
        }

        super::config::run_all_strategies(vec![
            Box::new(move || DiscoveryResult::from_candidates(Self::discover_wendybell(input)))
                as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || DiscoveryResult::from_candidates(Self::discover_tinkerbell2(input)))
                as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TinkerBellOldAdapter;

impl TinkerBellOldAdapter {
    pub const fn name(self) -> &'static str {
        "TinkerBellold"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let mut arcs: Vec<FileEvidence> = Vec::with_capacity(27);
        for ch in b'a'..=b'z' {
            let mut name = String::from("arc");
            name.push(ch as char);
            name.push_str(".dat");

            let pattern = Box::leak(name.into_boxed_str());
            arcs.push(FileEvidence::parse(pattern));
        }
        arcs.push(FileEvidence::parse("head.dat"));
        if check_file_all(input, &arcs) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        ext_text_out: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(addr) = ext_text_out else {
            return DiscoveryResult::NoMatch;
        };
        DiscoveryResult::Found(vec![HookCandidate {
            address: addr,
            config: HookConfig::tinkerbellold(),
        }])
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/tinkerbell.rs"]
mod tests;
