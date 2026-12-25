use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{find_call_address, find_call_and_entry_rel};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

pub const CP_UTF8: u32 = 65001;

pub const TEXTOUT_MODULE: &str = "gdi32.dll";
pub const TEXTOUT_SYMBOL: &str = "TextOutA";
pub const WCMB_MODULE: &str = "kernel32.dll";
pub const WCMB_SYMBOL: &str = "WideCharToMultiByte";

pub const YURIS4_SIG: &str =
    "52 68 00 42 5C 00 FF 15 ?? ?? ?? ?? 83 C4 0C EB 5F FF 35 ?? ?? ?? ?? 52";

pub const YURIS5_SIG: &str = "33 D2 88 14 0F A1 ?? ?? ?? ?? 8B 78 3C 8B 58 5C 88 14 3B";

pub const YURIS6_SIG: &str = "E9 ?? ?? ?? ?? BF ?? ?? ?? ?? 8A 17 47 88 16 46 84 D2";

pub const YURIS6_CHECKBEFORE: &str = "8B 78 ?? 8A 17 47 88 16 46 84 D2 75 F6";

const YURIS6_CHECK_LEN: usize = 13;

pub const CODEPAGECHECKER_SIG: &str = "68 A4 03 00 00 FF 15 ?? ?? ?? ??";

pub const YURIS6_DEFAULT_INDEX: u8 = 0x38;

pub const YURIS7_SIG: &str =
    "57 56 55 53 83 EC 10 8B 5C 24 24 8B 15 ?? ?? ?? ?? 8B 0C 9A C6 41 01 03 8B C3 E8";

pub const YURIS8_SIG: &str = "8B ?? 8B 94 24 ?? 00 00 00 8B 8C 24 ?? 00 00 00 E8 ?? ?? ?? ?? EB ?? 8B ?? 8B 94 24 ?? 00 00 00 8B 8C 24 ?? 00 00 00 E8 ?? ?? ?? ??";

pub const YURIS8_SIG2: &str = "8B ?? 8B 94 24 ?? 00 00 00 8B 8C 24 ?? 00 00 00 E8 ?? ?? ?? ?? EB ?? 8B ?? 8B ?? 8B 8C 24 ?? 00 00 00 E8 ?? ?? ?? ??";

const YURIS8_E8: usize = 39;
const YURIS8_E8_SIG2: usize = 34;

fn reg_ecx(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    {
        context.ecx
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        0usize
    }
}

fn reg_edi(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    {
        context.edi
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdi
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        0usize
    }
}

fn reg_edx(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    {
        context.edx
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdx
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        0usize
    }
}

fn strlen_at(addr: usize, cap: usize) -> Option<usize> {
    if addr == 0 {
        return None;
    }
    crate::engine::safe_read::find_byte(addr, 0, cap)
}

pub fn yuris6_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    use std::sync::Mutex;
    static LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let s = buffer.as_bytes();
    {
        let mut last = LAST.lock().expect("Yuris6 filter mutex");
        if *last == s {
            buffer.clear();
            return;
        }
        *last = s.to_vec();
    }

    let utf8 = hp.codepage == CP_UTF8 || hp.flags.contains(HookType::CODEC_UTF8);
    let mut data = buffer.as_bytes().to_vec();
    if utf8 {
        data = sub_span_keep_first(&data, b"\xE2\x89\xAA", b"\xEF\xBC\x8F", b"\xE2\x89\xAB");
        data = sub_span_keep_first(&data, b"\xEF\xBC\x9C", b"\xEF\xBC\x8F", b"\xEF\xBC\x9E");
    } else {
        data = sub_span_keep_first(&data, &[0x81, 0x83], &[0x81, 0x5e], &[0x81, 0x84]);
        data = sub_span_keep_first(&data, &[0x81, 0xe1], &[0x81, 0x5e], &[0x81, 0xe2]);
        char_replacer_bytes_buffer(&mut data, b'-');
        for lit in [
            &[0xef, 0xf0][..],
            &[0xef, 0xf1],
            &[0xef, 0xf2],
            &[0xef, 0xf3],
            &[0xef, 0xf4],
            &[0xef, 0xf5],
            &[0x81, 0x98],
        ] {
            data = remove_all_lit(&data, lit);
        }
    }
    buffer.assign_vec(data);
}

fn sub_span_keep_first(data: &[u8], open: &[u8], mid: &[u8], close: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    'outer: while i < data.len() {
        if data[i..].starts_with(open) {
            let o_end = i + open.len();
            if let Some(m_rel) = data[o_end..].windows(mid.len()).position(|w| w == mid) {
                let m_at = o_end + m_rel;
                if let Some(c_rel) = data[m_at + mid.len()..]
                    .windows(close.len())
                    .position(|w| w == close)
                {
                    out.extend_from_slice(&data[o_end..m_at]);
                    i = m_at + mid.len() + c_rel + close.len();
                    continue 'outer;
                }
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

fn remove_all_lit(data: &[u8], lit: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        if data[i..].starts_with(lit) {
            i += lit.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

fn char_replacer_bytes_buffer(data: &mut [u8], to: u8) {
    for b in data.iter_mut() {
        if *b == b'=' {
            *b = to;
        }
    }
}

pub fn yuris7_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let edi = reg_edi(context);
    if edi > 0x100 {
        return;
    }
    if !(0x60..=0x80).contains(&edi) {
        return;
    }
    let edx = reg_edx(context);

    let Some(len) = strlen_at(edx, 64) else {
        return;
    };
    if len > 2 {
        return;
    }
    let Some(head) = crate::engine::safe_read::bytes(edx, len) else {
        return;
    };
    if head.as_slice() == b"BG" || head.as_slice() == b"VO" {
        return;
    }
    *split = Some(edi);
    let clamp = len.min(2);
    buffer.assign_bytes(&head[..clamp]);
}

pub fn yuris_charset_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let ok = buffer.as_bytes().iter().all(|c| {
        matches!(
            *c,
            b'1' | b'2' | b'E' | b'C' | b'c' | b'R' | b'B' | b'P' | b'Z'
        )
    });
    if ok {
        buffer.clear();
    }
}

pub fn yuris9_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    static CACHE: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());
    let ecx = reg_ecx(context);

    let Some(len) = strlen_at(ecx, 4096) else {
        return;
    };
    if len <= 2 {
        return;
    }
    let Some(text) = crate::engine::safe_read::bytes(ecx, len) else {
        return;
    };

    if text[0] != b'"' && text[len - 1] != b'"' {
        return;
    }
    let mut cache = CACHE.lock().expect("yuris9 lru mutex");

    if let Some(pos) = cache.iter().position(|e| e == &text) {
        let seen = cache.remove(pos).expect("position checked");
        cache.push_front(seen);
        return;
    }
    cache.push_front(text.clone());
    while cache.len() > 4 {
        cache.pop_back();
    }
    drop(cache);

    buffer.assign_bytes(&text[1..len - 1]);
}

impl HookConfig {
    pub fn yuris2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "YU-RIS2",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn yuris4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "YU-RIS4",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn yuris5() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "YU-RIS5",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn yuris6(index: u8, codepage: u32) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "YU-RIS6",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage },
                Indirection::Indirect {
                    index: index as i32,
                },
            ),
            split: None,
            filter: Some(yuris6_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn yuris7(codepage: u32) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "yuris7",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edx),
                SourceEncoding::Ansi { codepage },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(yuris_charset_filter),
            text_fun: Some(yuris7_text_fun),
            line_separator: &[],
        }
    }

    pub fn yuris8(codepage: u32) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "yuris8",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(yuris_charset_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn yuris9(codepage: u32) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "yuris9",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT | HookType::FULL_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(yuris9_text_fun),
            line_separator: &[],
        }
    }

    pub fn yuris1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "YU-RIS",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edi),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Eax),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct YurisAdapter;

impl YurisAdapter {
    pub const fn name(self) -> &'static str {
        "Yuris"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            if FileEvidence::parse("noblesse.exe").matches_any(input) {
                return false;
            }
            FileEvidence::parse("pac/*.ypf").matches_any(input)
                || FileEvidence::parse("*.ypf").matches_any(input)
        })
    }

    pub fn required_exports() -> &'static [(&'static str, &'static str)] {
        &[(TEXTOUT_MODULE, TEXTOUT_SYMBOL)]
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("noblesse.exe").matches_any(input) {
            return DetectionResult::NoMatch;
        }

        let match_ypf = FileEvidence::parse("pac/*.ypf").matches_any(input)
            || FileEvidence::parse("*.ypf").matches_any(input);

        if match_ypf {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_full(input, None)
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        exports: Option<&dyn ExportInput>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let lookup = |module: &str, symbol: &str| -> Option<usize> {
            let exports = exports?;
            exports
                .exports()
                .iter()
                .find(|e| e.module.eq_ignore_ascii_case(module) && e.symbol == symbol)
                .map(|e| e.address)
        };

        let codepage = self.codepagechecker(input, lookup(WCMB_MODULE, WCMB_SYMBOL));

        let mut candidates = Vec::new();

        if let Some(textout) = lookup(TEXTOUT_MODULE, TEXTOUT_SYMBOL) {
            for range in input.ranges().iter().filter(|r| r.executable) {
                if let Some(addr) = self.scan_yuris1(range, textout) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::yuris1(),
                    });
                    break;
                }
            }
        }

        if let Some(target) = lookup(TEXTOUT_MODULE, TEXTOUT_SYMBOL) {
            for range in input.ranges().iter().filter(|r| r.executable) {
                if let Some(call_addr) = find_call_address(
                    (range, input.readable_main_ranges()),
                    Architecture::X86,
                    target,
                    0,
                    0,
                ) {
                    candidates.push(HookCandidate {
                        address: call_addr,
                        config: HookConfig::yuris2(),
                    });
                }
            }
        }

        let pat4 = BytePattern::must_parse(YURIS4_SIG);
        let pat5 = BytePattern::must_parse(YURIS5_SIG);
        let pat6 = BytePattern::must_parse(YURIS6_SIG);
        let pat7 = BytePattern::must_parse(YURIS7_SIG);
        let pat8 = BytePattern::must_parse(YURIS8_SIG);
        let pat8b = BytePattern::must_parse(YURIS8_SIG2);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat4.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + 12) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::yuris4(),
                    });
                }
            }

            if let Some(offset) = pat5.find(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::yuris5(),
                    });
                }
                break;
            }
        }

        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat6.find(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let mut index = YURIS6_DEFAULT_INDEX;
                if offset >= YURIS6_CHECK_LEN {
                    let window = &range.bytes[offset - YURIS6_CHECK_LEN..offset];
                    let probe = BytePattern::must_parse(YURIS6_CHECKBEFORE);
                    if probe.matches(window) {
                        index = window[2];
                    }
                }
                candidates.push(HookCandidate {
                    address: match_addr,
                    config: HookConfig::yuris6(index, codepage),
                });
            }

            if let Some(offset) = pat7.find(&range.bytes)
                && let Some(addr) = range.base.checked_add(offset)
            {
                candidates.push(HookCandidate {
                    address: addr,
                    config: HookConfig::yuris7(codepage),
                });
            }

            let hit8 = Self::scan_yuris8(range, &pat8, YURIS8_E8, codepage, &mut candidates);
            if !hit8 {
                Self::scan_yuris8(range, &pat8b, YURIS8_E8_SIG2, codepage, &mut candidates);
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }

    pub fn codepagechecker(self, input: &dyn ScanInput, wcmb_slot: Option<usize>) -> u32 {
        const CP_UTF8: u32 = 65001;
        let Some(wcmb) = wcmb_slot else {
            return 0;
        };
        let slot_le = (wcmb as u32).to_le_bytes();
        let mut bytes = vec![0x68u8, 0xa4, 0x03, 0x00, 0x00, 0xff, 0x15];
        bytes.extend_from_slice(&slot_le);
        let Ok(pattern) = BytePattern::from_bytes_mask(&bytes, &[u8::MAX; 11]) else {
            return 0;
        };
        for range in input.ranges().iter().filter(|r| r.executable) {
            if pattern.find(&range.bytes).is_some() {
                return CP_UTF8;
            }
        }
        0
    }

    fn scan_yuris1(self, range: &super::ScanRange, textout: usize) -> Option<usize> {
        let entry = find_call_and_entry_both_local(range, textout, 0xec83)?;

        let entry2 =
            find_call_and_entry_rel(range, Architecture::X86, entry.wrapping_sub(4), 0xec83)?;

        let entry3 = find_call_or_jmp_rel_bounded(
            range,
            entry2.wrapping_sub(4),
            0x1000 + 0x10000,
            range.bytes.len(),
        )?;

        let start_idx = entry3.checked_sub(range.base)?;
        if start_idx < 4 {
            return None;
        }
        let floor = entry3.saturating_sub(0x100).max(range.base);
        let mut i = entry3 - 4;
        while i > floor {
            let idx = i - range.base;
            let word = u16::from_le_bytes([*range.bytes.get(idx)?, *range.bytes.get(idx + 1)?]);
            if word == 0xc085 {
                let t_word =
                    u16::from_le_bytes([*range.bytes.get(idx + 2)?, *range.bytes.get(idx + 3)?]);

                if (t_word & 0xff) == 0x76 {
                    return i.checked_add(4);
                }

                if t_word == 0x860f {
                    return i.checked_add(8);
                }
            }
            i -= 1;
        }
        None
    }

    fn scan_yuris8(
        range: &super::ScanRange,
        pat: &BytePattern,
        e8_index: usize,
        codepage: u32,
        out: &mut Vec<HookCandidate>,
    ) -> bool {
        let Some(offset) = pat.find(&range.bytes) else {
            return false;
        };
        let Some(match_addr) = range.base.checked_add(offset) else {
            return false;
        };

        let Some(hook_at) = match_addr.checked_add(e8_index) else {
            return false;
        };
        out.push(HookCandidate {
            address: hook_at,
            config: HookConfig::yuris8(codepage),
        });

        if let Some(rel) = range
            .bytes
            .get(offset + e8_index + 1..offset + e8_index + 5)
        {
            let rel = i32::from_le_bytes(rel.try_into().expect("rel32"));
            if let Some(calltarget) = (hook_at)
                .wrapping_add(5)
                .wrapping_add_signed(rel as isize)
                .checked_sub(range.base)
                && calltarget < range.base + range.bytes.len()
            {
                out.push(HookCandidate {
                    address: calltarget + range.base,
                    config: HookConfig::yuris9(codepage),
                });
            }
        }
        true
    }
}

fn find_call_and_entry_both_local(range: &super::ScanRange, fun: usize, sig: u32) -> Option<usize> {
    let bytes = &range.bytes;
    let sig_low = (sig & 0xffff) as u16;
    let size = bytes.len().saturating_sub(4);
    let mut i = 0x1000usize;
    while i < size {
        let t: u32;
        if bytes.get(i) == Some(&0xe8) {
            t = u32::from_le_bytes(bytes.get(i + 1..i + 5)?.try_into().expect("rel32"));
            let matched = (range.base.wrapping_add(i))
                .wrapping_add(5)
                .wrapping_add(t as usize)
                == fun;
            if matched {
                return backward_word_entry(range, bytes, i, sig_low);
            }

            i += 5;
        } else if bytes.get(i..i + 2) == Some(&[0xff, 0x15]) {
            t = u32::from_le_bytes(bytes.get(i + 2..i + 6)?.try_into().expect("disp32"));
            let slot = t as usize;
            let in_span = slot >= range.base && slot <= range.base + size - 4;
            let matched = in_span
                && u32::from_le_bytes(
                    bytes
                        .get(slot - range.base..slot - range.base + 4)?
                        .try_into()
                        .expect("slot"),
                ) == fun as u32;
            if matched {
                return backward_word_entry(range, bytes, i, sig_low);
            }

            if in_span {
                i += 6;
            }
        }
        i += 1;
    }
    None
}

fn backward_word_entry(
    range: &super::ScanRange,
    bytes: &[u8],
    i: usize,
    sig_low: u16,
) -> Option<usize> {
    let stop = i.saturating_sub(0x800);
    let mut j = i;
    while j > stop {
        if let Some(window) = bytes.get(j..j + 2)
            && u16::from_le_bytes(window.try_into().expect("word")) == sig_low
        {
            return range.base.checked_add(j);
        }
        j -= 1;
    }
    None
}

fn find_call_or_jmp_rel_bounded(
    range: &super::ScanRange,
    fun: usize,
    lower: usize,
    upper: usize,
) -> Option<usize> {
    let bytes = &range.bytes;
    let size = bytes.len().saturating_sub(4).min(upper);
    let mut i = lower.max(0x1000);
    while i < size {
        if bytes.get(i) == Some(&0xe8) {
            let Some(rel) = bytes.get(i + 1..i + 5) else {
                break;
            };
            let target = (range.base.wrapping_add(i))
                .wrapping_add(5)
                .wrapping_add(u32::from_le_bytes(rel.try_into().expect("rel32")) as usize);
            if fun == target {
                return range.base.checked_add(i);
            }
            i += 5;
        }
        i += 1;
    }
    None
}

#[cfg(test)]
#[path = "../../tests/unit/engine/yuris.rs"]
mod tests;
