use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::find_push_imm32_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub const FILE_EVIDENCE: &[&str] = &["Data/GRP.ARC", "Data/SCR.ARC", "Data/SND.ARC"];

pub const SNR_MODULE: &str = "HdSnr3.dll";
pub const SNR_SYMBOL: &str = "snrGetString";

const SIG_G3_ALL: &str =
    "8a 14 30 03 c6 33 c9 80 fa 5c 75 ?? 8a 50 01 80 fa 6c 74 ?? 80 fa 70 74 ?? 80 fa 77 75 ??";

const SIG_G2: &str = "8b cb 8b f0 8b c1 8b fd c1 e9 02 f3 a5";

const DATA_LITERAL: &str = "25 73 5c 70 5c 6c";

const E8: &str = "e8";

const E8_WINDOW: usize = 0x10;

const G2_WINDOW: usize = 0x100;

fn reg_esi(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    {
        context.esi
    }
    #[cfg(target_arch = "x86_64")]
    {
        (context.rsi as u32) as usize
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = context;
        0usize
    }
}

fn reg_eax(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    {
        context.eax
    }
    #[cfg(target_arch = "x86_64")]
    {
        (context.rax as u32) as usize
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = context;
        0usize
    }
}

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

pub fn groover3_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    if reg_esi(context) != 0 {
        return;
    }
    let eax = reg_eax(context);
    if eax == 0 {
        return;
    }
    buffer.assign_bytes(&read_cstr(eax, 4096));
}

pub fn groover3_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"\\p\\l");
}

const ALL_ASCII_PROBE_LEN: usize = 1500;

const GREEN_GREEN2_READ_CAP: usize = 4096;

const PL_SUFFIX_UTF16: [u16; 4] = [b'\\' as u16, b'p' as u16, b'\\' as u16, b'l' as u16];

const HALFWIDTH_DAKUTEN: u16 = 0xff9e;
const HALFWIDTH_HANDAKUTEN: u16 = 0xff9f;

fn halfwidth_kana_to_hiragana(c: char) -> Option<char> {
    Some(match c {
        '｢' => '「',
        '｣' => '」',
        'ｧ' => 'ぁ',
        'ｨ' => 'ぃ',
        'ｩ' => 'ぅ',
        'ｪ' => 'ぇ',
        'ｫ' => 'ぉ',
        'ｬ' => 'ゃ',
        'ｭ' => 'ゅ',
        'ｮ' => 'ょ',
        'ｱ' => 'あ',
        'ｲ' => 'い',
        'ｳ' => 'う',
        'ｴ' => 'え',
        'ｵ' => 'お',
        'ｶ' => 'か',
        'ｷ' => 'き',
        'ｸ' => 'く',
        'ｹ' => 'け',
        'ｺ' => 'こ',
        'ｻ' => 'さ',
        'ｼ' => 'し',
        'ｽ' => 'す',
        'ｾ' => 'せ',
        'ｿ' => 'そ',
        'ﾀ' => 'た',
        'ﾁ' => 'ち',
        'ﾂ' => 'つ',
        'ﾃ' => 'て',
        'ﾄ' => 'と',
        'ﾅ' => 'な',
        'ﾆ' => 'に',
        'ﾇ' => 'ぬ',
        'ﾈ' => 'ね',
        'ﾉ' => 'の',
        'ﾊ' => 'は',
        'ﾋ' => 'ひ',
        'ﾌ' => 'ふ',
        'ﾍ' => 'へ',
        'ﾎ' => 'ほ',
        'ﾏ' => 'ま',
        'ﾐ' => 'み',
        'ﾑ' => 'む',
        'ﾒ' => 'め',
        'ﾓ' => 'も',
        'ﾔ' => 'や',
        'ﾕ' => 'ゆ',
        'ﾖ' => 'よ',
        'ﾗ' => 'ら',
        'ﾘ' => 'り',
        'ﾙ' => 'る',
        'ﾚ' => 'れ',
        'ﾛ' => 'ろ',
        'ﾜ' => 'わ',
        'ｦ' => 'を',
        'ﾝ' => 'ん',
        'ｰ' => 'ー',
        'ｯ' => 'っ',
        '､' => '、',
        '?' => '？',
        '｡' => '。',
        '!' => '！',
        '○' => '〇',
        '･' => '…',
        'ﾟ' => '？',
        'ﾞ' => '！',
        _ => return None,
    })
}

pub fn groover2_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let eax = reg_eax(context);
    if eax == 0 {
        return;
    }
    let raw = read_cstr(eax, GREEN_GREEN2_READ_CAP);
    let probe_len = raw.len().min(ALL_ASCII_PROBE_LEN);
    if raw[..probe_len].iter().all(|&byte| byte <= 0x7f) {
        return;
    }
    const CP932: u32 = 932;
    let Some(decoded) = crate::install::decode_ansi(CP932, &raw) else {
        return;
    };
    let mut units: Vec<u16> = decoded.encode_utf16().collect();

    let ends_with_pl = units.ends_with(&PL_SUFFIX_UTF16);
    *split = if ends_with_pl { Some(1) } else { None };
    if ends_with_pl {
        units.truncate(units.len() - PL_SUFFIX_UTF16.len());
    }

    let mut result: Vec<u16> = Vec::with_capacity(units.len());
    let mut i = 0usize;
    while i < units.len() {
        let unit = units[i];
        let mapped = char::from_u32(u32::from(unit)).and_then(halfwidth_kana_to_hiragana);
        match mapped {
            Some(base) => {
                let mut code = base as u32;
                match units.get(i + 1).copied() {
                    Some(HALFWIDTH_DAKUTEN) => {
                        code += 1;
                        i += 1;
                    }
                    Some(HALFWIDTH_HANDAKUTEN) => {
                        code += 2;
                        i += 1;
                    }
                    _ => {}
                }
                result.push(code as u16);
            }
            None => result.push(unit),
        }
        i += 1;
    }

    buffer.assign_utf16(&result);
}

impl HookConfig {
    fn groover3_all() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GROOVER",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::BaseOffset(0),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(groover3_filter),
            text_fun: Some(groover3_text_fun),
            line_separator: &[],
        }
    }

    fn groover3_textonly() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GROOVER",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(super::config::StackSlot::X86(
                    super::config::X86StackSlot(2),
                )),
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

    fn groover2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GROOVER",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF16,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(groover2_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GrooverAdapter;

impl GrooverAdapter {
    pub const fn name(self) -> &'static str {
        "GROOVER"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::FileAll(FILE_EVIDENCE), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_full(self, input: &dyn ScanInput, snr: Option<usize>) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        if let Some(snr) = snr {
            return self.green_green2(input, snr);
        }
        self.green_green3(input)
    }

    fn green_green2(self, input: &dyn ScanInput, snr: usize) -> DiscoveryResult {
        let sig = BytePattern::must_parse(SIG_G2);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let start_idx = snr.saturating_sub(range.base);
            if start_idx >= range.bytes.len() {
                continue;
            }
            let stop_idx = (start_idx + G2_WINDOW).min(range.bytes.len());
            let Some(offset) = sig.find(&range.bytes[start_idx..stop_idx]) else {
                continue;
            };
            let Some(address) = range.base.checked_add(start_idx + offset) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::groover2(),
            }]);
        }
        DiscoveryResult::NoMatch
    }

    fn green_green3(self, input: &dyn ScanInput) -> DiscoveryResult {
        let all_sig = BytePattern::must_parse(SIG_G3_ALL);
        let literal = BytePattern::must_parse(DATA_LITERAL);
        let e8 = BytePattern::must_parse(E8);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = all_sig.find(&range.bytes)
                && let Some(address) = range.base.checked_add(offset)
            {
                candidates.push(HookCandidate {
                    address,
                    config: HookConfig::groover3_all(),
                });
            }

            let Some(lit_off) = literal.find(&range.bytes) else {
                continue;
            };
            let Some(lit_addr) = range.base.checked_add(lit_off) else {
                continue;
            };
            let Some(push_addr) = find_push_imm32_in_range(
                range,
                lit_addr,
                range.base,
                range.base + range.bytes.len(),
            ) else {
                continue;
            };
            let Some(e8_off) =
                e8.find(&range.bytes[(push_addr - range.base).min(range.bytes.len())..])
            else {
                continue;
            };
            let e8_addr = push_addr + e8_off;
            if e8_addr >= push_addr + E8_WINDOW {
                continue;
            }
            candidates.push(HookCandidate {
                address: e8_addr,
                config: HookConfig::groover3_textonly(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/groover.rs"]
mod tests;
