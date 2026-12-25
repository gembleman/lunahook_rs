use super::check::{CheckBy, FileEvidence};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_import_entry,
    find_xref_reverse_check_call_op, main_module_base, reverse_find_in_range,
    reverse_find_in_range_aligned,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_bytes;
use std::sync::Mutex;

pub const CIRCUS12_SIG: &str = "3C 24 0F 85 ?? ?? ?? ?? 8A 47 01 47 3C 6E 75 ?? A0 ?? ?? ?? ?? B9 ?? ?? ?? ?? 84 C0 0F 84 ?? ?? ?? ?? 88 06 8A 41 01 46 41 84 C0 75 ?? E9 ?? ?? ?? ?? 3C 66 75 ??";

pub const DCOLD_NAME_SIG: &str = "57 6a 01 68 58 02 00 00 68 20 03 00 00 6a 00 6a 00 e8 ?? ?? ?? ?? 8b 7c 24 1c 83 c4 14 80 3f 00 74 ?? 8b c7 8d 50 01 8a 08 40 84 c9 75 ?? 2b c2 6b c0 1a";

pub const DCOLD_SETAKUSHI_SIG: &str = "56 8b 74 24 08 8b 46 04 8b 56 1c 8b 0e 57 03 d0 52 8b 56 18 03 d1 52 50 51 e8 ?? ?? ?? ?? 8b 7c 24 20 83 c4 10 80 3f 40 75 ?? 80 7f 01 73 75 ?? f6 46 08 80 74 ??";

pub const DCOLD_TEXT_SIG: &str = "80 3d ?? ?? ?? ?? 40 89 35 ?? ?? ?? ?? 75 13 80 3d ?? ?? ?? ?? 4b 75 0a c7 05 ?? ?? ?? ?? 02 00 00 00 b8 ?? ?? ?? ?? 8d 50 01 eb ??";

pub const MIYAKO_CHECK_SIG: &str = "80 3c 3b 81 75 ?? 80 7c 3b 01 6d 75 ??";

pub const CIRCUS_OLD_GATE_SIG: &str =
    "81 FF 40 81 00 00 0F 84 ?? ?? ?? ?? 83 FF 20 0F 84 ?? ?? ?? ??";

pub const CIRCUS2_PROBE: &str = "3C 24 75";

pub const CIRCUS_C2_SIG: &str = "8B B4 24 ?? ?? 00 00 80 3E 00";

const CCCC_SIG: &str = "CC CC CC CC";

pub static DCOLD_TEXT_PTR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn read_u8_at(addr: usize) -> u8 {
    crate::engine::safe_read::u8(addr).unwrap_or(0)
}

pub fn dcold_setakushi_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let s = String::from_utf8_lossy(buffer.as_bytes()).to_string();
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if seen.iter().any(|item| item == &s) {
        buffer.clear();
        return;
    }
    if seen.len() >= 3 {
        seen.remove(0);
    }
    seen.push(s);
}

pub fn circus_common_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let bytes = re_sub_bytes(
        buffer.as_bytes(),
        r"\x81\x6f(.*?)\x81\x5e(.*?)\x81\x70",
        "$2",
    );
    let bytes = re_sub_bytes(&bytes, r"\n(\x81\x40)*", "");
    buffer.assign_bytes(&bytes);
}

pub fn miyako_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    static LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let s = buffer.as_bytes().to_vec();
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if *last == s {
        buffer.clear();
        return;
    }
    *last = s;
    drop(last);
    circus_common_filter(buffer, hp);
}

pub fn circus2_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    string_filter_bytes(buffer, b"@s");
    let view = buffer.ascii_view();
    if find_subslice(&view, b"@i").is_some() || find_subslice(&view, b"@y").is_some() {
        drop(view);
        buffer.clear();
        return;
    }
    drop(view);
    circus_common_filter(buffer, hp);
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn dcold_text_fun(
    _context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    use std::sync::atomic::Ordering;
    let ptr = DCOLD_TEXT_PTR.load(Ordering::Relaxed);
    if ptr == 0 {
        return;
    }
    let mut bytes = Vec::new();
    let mut p = ptr;
    while bytes.len() < 16 * 1024 {
        let b = read_u8_at(p);
        if b == 0 {
            break;
        }
        bytes.push(b);
        p += 1;
    }
    buffer.assign_bytes(&bytes);
}

pub(crate) fn dcold_text_rebuild(translated: &[u8], origin_len: usize) -> Vec<u8> {
    let mut bytes = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end])
        .to_vec();
    bytes.truncate(origin_len);
    bytes.push(0);
    bytes
}

pub(crate) fn dcold_text_embed_callback(
    _config: &HookConfig,
    _context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    use std::sync::atomic::Ordering;
    let ptr = DCOLD_TEXT_PTR.load(Ordering::Relaxed);
    if ptr == 0 {
        return None;
    }
    let mut origin_len = 0usize;
    while origin_len < 16 * 1024 && read_u8_at(ptr.wrapping_add(origin_len)) != 0 {
        origin_len += 1;
    }
    if origin_len == 0 {
        return None;
    }
    let bytes = dcold_text_rebuild(translated, origin_len);
    Some(EmbedWrite::in_place(ptr, bytes))
}

fn circus_embed_ltrim(text_addr: usize) -> usize {
    if read_u8_at(text_addr) != b'@' {
        return text_addr;
    }
    let mut cursor = text_addr;
    loop {
        cursor = match cursor.checked_add(1) {
            Some(next) => next,
            None => return cursor,
        };
        if (read_u8_at(cursor) as i8) <= 0 {
            break;
        }
    }
    cursor
}

pub fn circus_embed_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let text_addr = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    if text_addr == 0 {
        return;
    }
    let trimmed_addr = circus_embed_ltrim(text_addr);
    if trimmed_addr == 0 || read_u8_at(trimmed_addr) == 0 {
        return;
    }
    let bytes = crate::engine::safe_read::c_string(trimmed_addr, 16 * 1024);
    buffer.assign_bytes(&bytes);
}

pub(crate) fn circus_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let slot_address = context.stack_slot_address(2)?;
    let text_addr = unsafe { context.read_stack_slot(2) }?;
    if text_addr == 0 {
        return None;
    }

    let trimmed_addr = circus_embed_ltrim(text_addr);
    let prefix_len = trimmed_addr.saturating_sub(text_addr);
    let prefix = if prefix_len == 0 {
        Vec::new()
    } else {
        crate::engine::safe_read::bytes(text_addr, prefix_len)?
    };

    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);

    let mut new_data = Vec::with_capacity(prefix.len() + translated.len() + 1);
    new_data.extend_from_slice(&prefix);
    new_data.extend_from_slice(translated);
    new_data.push(0);

    Some(EmbedWrite::memory(slot_address, new_data))
}

impl HookConfig {
    pub fn circus12() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Circus1_2",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn dcold_name() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "dcold_name",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::EMBED_AFTER_NEW,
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

    pub fn dcold_setakushi() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "dcold_setakushi",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(dcold_setakushi_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn dcold_text() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "dcold_TEXT",
            hook_type: HookType::USING_STRING | HookType::EMBED_ABLE | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(circus_common_filter),
            text_fun: Some(dcold_text_fun),
            line_separator: &[],
        }
    }

    pub fn circus1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Circus1",
            hook_type: HookType::DATA_INDIRECT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 0 },
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: Some(circus1_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn circus3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Circus3",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(miyako_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn circus_old() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Circus",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn circus2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Circus",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn embed_circus() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedCircus",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::NO_CONTEXT
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(circus2_filter),
            text_fun: Some(circus_embed_text_fun),
            line_separator: &[],
        }
    }

    pub fn circus2_3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Circus2_3",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(circus2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn circus2_2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Circus2_2",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Esi),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(circus2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn circus1_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"\x81\x40");
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CircusAdapter;

impl CircusAdapter {
    pub const fn name(self) -> &'static str {
        "Circus"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            let c1 = FileEvidence::parse("AdvData/DAT/NAMES.DAT").matches_any(input);
            let old_files = [
                "Pack/Bg.pak",
                "Pack/Bustup.pak",
                "Pack/Cg.pak",
                "Pack/Movie*.pak",
                "Pack/Script.pak",
                "Pack/Sound.pak",
                "Pack/System.pak",
                "Pack/Thumbnail.pak",
            ];
            let old = old_files
                .iter()
                .all(|p| FileEvidence::parse(p).matches_any(input));
            let c2 = FileEvidence::parse("AdvData/GRP/NAMES.DAT").matches_any(input)
                || FileEvidence::parse("AdvData/GRP/Circus2.CRX").matches_any(input);
            c1 || old || c2
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let c1 = FileEvidence::parse("AdvData/DAT/NAMES.DAT").matches_any(input);
        let old_files = [
            "Pack/Bg.pak",
            "Pack/Bustup.pak",
            "Pack/Cg.pak",
            "Pack/Movie*.pak",
            "Pack/Script.pak",
            "Pack/Sound.pak",
            "Pack/System.pak",
            "Pack/Thumbnail.pak",
        ];
        let old = old_files
            .iter()
            .all(|p| FileEvidence::parse(p).matches_any(input));

        let c2 = FileEvidence::parse("AdvData/GRP/NAMES.DAT").matches_any(input)
            || FileEvidence::parse("AdvData/GRP/Circus2.CRX").matches_any(input);

        if c1 || old || c2 {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_glyph_slot(input, None)
    }

    pub fn discover_with_glyph_slot(
        self,
        input: &dyn ScanInput,
        glyph: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let glyph_slot = glyph.and_then(|glyph| {
            let main_ranges = input.readable_main_ranges();
            let module_base = main_module_base(main_ranges)?;
            find_import_entry(main_ranges, module_base, glyph)
        });

        let mut candidates = Vec::new();
        let pat_circus12 = BytePattern::must_parse(CIRCUS12_SIG);
        let pat_dcold_name = BytePattern::must_parse(DCOLD_NAME_SIG);
        let pat_dcold_setakushi = BytePattern::must_parse(DCOLD_SETAKUSHI_SIG);
        let pat_dcold_text = BytePattern::must_parse(DCOLD_TEXT_SIG);
        let probe_circus2 = BytePattern::must_parse(CIRCUS2_PROBE);
        use std::sync::atomic::Ordering;

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_circus12.scan(&range.bytes) {
                if let Some(fn_addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|addr| find_enclosing_aligned_function(range, addr, 0x40))
                {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::circus12(),
                    });
                }
            }

            'circus1: for i in 0..range.bytes.len().saturating_sub(4) {
                let bytes = &range.bytes;
                if bytes[i] == 0x3C && bytes[i + 1] == 0x0A && bytes[i + 3] != 0 {
                    let limit = (i + 0x100).min(bytes.len());
                    for j in i..limit {
                        if bytes[j] == 0xC3 {
                            break;
                        }
                        if bytes[j] == 0xE8 && j + 5 <= bytes.len() {
                            let rel = i32::from_le_bytes([
                                bytes[j + 1],
                                bytes[j + 2],
                                bytes[j + 3],
                                bytes[j + 4],
                            ]);
                            let call_site = (range.base + j + 5) as i64;
                            let k = call_site.wrapping_add(rel as i64) as usize;
                            if k > range.base && k < range.base + bytes.len() {
                                if let Some(candidate) = miyako(input, k) {
                                    candidates.push(candidate);
                                } else {
                                    candidates.push(HookCandidate {
                                        address: k,
                                        config: HookConfig::circus1(),
                                    });
                                }
                                break 'circus1;
                            }
                        }
                    }
                }
            }

            let name_hit: Option<usize> = pat_dcold_name
                .scan(&range.bytes)
                .into_iter()
                .next()
                .and_then(|off| range.base.checked_add(off));
            let text_hit: Option<usize> = pat_dcold_text.scan(&range.bytes).into_iter().next();
            if let (Some(name_addr), Some(text_off)) = (name_hit, text_hit) {
                candidates.push(HookCandidate {
                    address: name_addr,
                    config: HookConfig::dcold_name(),
                });

                if let (Some(p1), Some(p2)) = (
                    read_u32_le(range, text_off + 2),
                    read_u32_le(range, text_off + 17),
                ) && p1.wrapping_add(1) == p2
                    && let Some(text_addr) = range.base.checked_add(text_off)
                {
                    DCOLD_TEXT_PTR.store(p1 as usize, Ordering::Relaxed);
                    candidates.push(HookCandidate {
                        address: text_addr,
                        config: HookConfig::dcold_text(),
                    });

                    for offset in pat_dcold_setakushi.scan(&range.bytes) {
                        if let Some(addr) = range.base.checked_add(offset) {
                            candidates.push(HookCandidate {
                                address: addr,
                                config: HookConfig::dcold_setakushi(),
                            });
                        }
                    }
                }
            }

            'hook2: for offset in probe_circus2.scan(&range.bytes) {
                if let Some(match_addr) = range.base.checked_add(offset) {
                    if let Some(fn_addr) = find_enclosing_aligned_function(range, match_addr, 0x80)
                    {
                        candidates.push(HookCandidate {
                            address: fn_addr,
                            config: HookConfig::circus2(),
                        });
                        candidates.push(HookCandidate {
                            address: fn_addr,
                            config: HookConfig::embed_circus(),
                        });
                    }
                    break 'hook2;
                }
            }

            if let Some(slot) = glyph_slot
                && let Some(candidate) = circus_old(range, input, slot)
            {
                candidates.push(candidate);
            }

            if let Some(slot) = glyph_slot
                && let Some(pair) = c2(input, range, slot)
            {
                candidates.extend(pair);
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

fn read_u32_le(range: &ScanRange, offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        range.bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn miyako(input: &dyn ScanInput, k: usize) -> Option<HookCandidate> {
    let mut fs = Vec::new();
    for range in input.ranges().iter().filter(|r| r.executable) {
        fs.extend(find_xref_reverse_check_call_op(range, k, 0xe8));
    }
    if fs.len() != 2 {
        return None;
    }
    let f0 = fs[0];
    let range = input
        .ranges()
        .iter()
        .find(|r| f0 >= r.base && f0 < r.base + r.bytes.len() && r.executable)?;
    let f = find_enclosing_aligned_function(range, f0, MAX_FUNCTION_SIZE)?;
    let check = BytePattern::must_parse(MIYAKO_CHECK_SIG);
    let start = f - range.base;
    let stop = (start + 0x100).min(range.bytes.len());
    if start >= stop || check.find(&range.bytes[start..stop]).is_none() {
        return None;
    }
    Some(HookCandidate {
        address: f,
        config: HookConfig::circus3(),
    })
}

fn circus_old(range: &ScanRange, input: &dyn ScanInput, slot: usize) -> Option<HookCandidate> {
    let call = find_iat_dispatch_in_range(range, slot)?;
    let func = find_enclosing_aligned_function(range, call, MAX_FUNCTION_SIZE)?;

    let gate = BytePattern::must_parse(CIRCUS_OLD_GATE_SIG);
    let start = func - range.base;
    let stop = call - range.base;
    if start >= stop || gate.find(&range.bytes[start..stop]).is_none() {
        return None;
    }

    let mut refs = Vec::new();
    for r in input.ranges().iter().filter(|r| r.executable) {
        refs.extend(find_xref_reverse_check_call_op(r, func, 0xe8));
    }
    let func = if refs.len() == 3 {
        let r = input
            .ranges()
            .iter()
            .find(|r| refs[0] >= r.base && refs[0] < r.base + r.bytes.len())?;
        find_enclosing_aligned_function(r, refs[0], MAX_FUNCTION_SIZE)?
    } else {
        func
    };
    Some(HookCandidate {
        address: func,
        config: HookConfig::circus_old(),
    })
}

fn find_iat_dispatch_in_range(range: &ScanRange, slot: usize) -> Option<usize> {
    super::scan::find_iat_call_or_mov(range, slot, None)
}

fn c2(input: &dyn ScanInput, anchor_range: &ScanRange, slot: usize) -> Option<Vec<HookCandidate>> {
    let _ = anchor_range;

    let slot_pattern =
        BytePattern::from_bytes_mask(&(slot as u32).to_le_bytes(), &[u8::MAX; 4]).ok()?;
    let mut last: Option<(&ScanRange, usize)> = None;
    for range in input.ranges().iter().filter(|r| r.executable) {
        for off in slot_pattern.scan(&range.bytes) {
            last = Some((range, off));
        }
    }
    let (range, off) = last?;
    let addr = range.base.checked_add(off)?;

    let cccc = BytePattern::must_parse(CCCC_SIG);
    let funcaddr = reverse_find_in_range_aligned(&cccc, range, addr, 0x1000, 4, true);

    let sig = BytePattern::must_parse(CIRCUS_C2_SIG);
    let funcaddr2 = reverse_find_in_range(&sig, range, addr, 0x1000);

    let mut out = Vec::new();
    if let Some(f) = funcaddr {
        out.push(HookCandidate {
            address: f,
            config: HookConfig::circus2_3(),
        });
    }
    if let Some(f2) = funcaddr2
        && let Some(site) = f2.checked_add(7)
    {
        out.push(HookCandidate {
            address: site,
            config: HookConfig::circus2_2(),
        });
    }
    if out.is_empty() { None } else { Some(out) }
}

super::impl_engine_adapter!(CircusAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/circus.rs"]
mod tests;
