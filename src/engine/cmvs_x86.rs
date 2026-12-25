use super::check::{CheckBy, check};
use super::cmvs::EVIDENCE;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{
    CALLER_SEARCH_SIZE, MAX_FUNCTION_SIZE, find_enclosing_aligned_function,
    find_enclosing_aligned_function_strict, find_iat_call_or_mov, find_import_entry,
    find_multi_caller_address, main_module_base,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::ithsys::is_shiftjis_lead_byte;
use crate::params::{HookParam, HookType};
use crate::text::{InvalidEncodingPolicy, TextReadMode, TextReadOptions};

const SCENARIO_SIGNATURES: &[&str] = &[
    "b8 cd cc cc cc f7 e1 c1 ea 02 d1 e9 2b ca",
    "f7 e1 8b 85 d8 fd ff ff d1 e9 c1 ea 02 2b ca",
];

const HISTORY_SIGNATURE: &str = "b8 cd cc cc cc f7 e1 d1 e9 c1 ea 02 2b ca";

const H2_SIGNATURE: &str =
    "8a 0f 8a c1 3c 5c 0f 84 ?? ?? ?? ?? 3c 7b 0f 84 ?? ?? ?? ?? 51 e8 ?? ?? ?? ?? 85 c0";

const H2_CHECK: &str =
    "66 0f be 07 66 0f be 4f 01 83 c7 02 66 c1 e0 08 66 23 cb 33 db 66 0b c8 b8 4a 81 00 00";

const H2_CHECK_SPAN: usize = 0x100;

const CALLER_SIGNATURES: [u32; 2] = [0xec83, 0x00ec_8b55];

const PROLOGUE: [u8; 3] = [0x55, 0x8b, 0xec];

type Token<'a> = &'a [u8];

fn tokens(text: &[u8]) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(&first) = rest.first() {
        let width = if is_shiftjis_lead_byte(first) { 2 } else { 1 };
        let (token, tail) = rest.split_at(width.min(rest.len()));
        out.push(token);
        rest = tail;
    }
    out
}

fn position(tokens: &[Token<'_>], from: usize, byte: u8, barriers: &[u8]) -> Option<usize> {
    let offset = tokens[from..]
        .iter()
        .position(|token| *token == [byte] || matches!(token, [one] if barriers.contains(one)))?;
    (tokens[from + offset] == [byte]).then_some(from + offset)
}

fn strip_ruby(text: &[u8]) -> Vec<u8> {
    let tokens = tokens(text);
    let mut out = Vec::with_capacity(text.len());
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index] == b"{"
            && let Some(slash) = position(&tokens, index + 1, b'/', b"{}\n")
            && let Some(close) = position(&tokens, slash + 1, b'}', b"\n")
        {
            out.extend(tokens[index + 1..slash].concat());
            index = close + 1;
        } else {
            out.extend_from_slice(tokens[index]);
            index += 1;
        }
    }
    out
}

fn remove_command(text: &[u8], command: u8) -> Vec<u8> {
    let tokens = tokens(text);
    let mut out = Vec::with_capacity(text.len());
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index] == b"\\"
            && tokens.get(index + 1).is_some_and(|token| *token == b"w")
            && tokens
                .get(index + 2)
                .is_some_and(|token| *token == [command])
        {
            index += 3;
        } else {
            out.extend_from_slice(tokens[index]);
            index += 1;
        }
    }
    out
}

pub fn cmvs_x86_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let text = strip_ruby(buffer.as_bytes());
    let text = remove_command(&remove_command(&text, b'c'), b's');
    buffer.assign_bytes(&text);
}

const fn stack(slot: usize) -> ExtractionSource {
    ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot)))
}

impl HookConfig {
    pub fn cmvs_x86_char(slot: usize) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CMVS",
            hook_type: HookType::CODEC_ANSI_BE.union(HookType::USING_SPLIT),
            extraction: ExtractionSpec {
                source: stack(slot),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: TextReadMode::SingleChar,
                    invalid: InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn cmvs_x86_embed(name: &'static str) -> Self {
        Self {
            architecture: Architecture::X86,
            name,
            hook_type: HookType::USING_STRING
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW)
                .union(HookType::EMBED_DYNA_SJIS),
            extraction: ExtractionSpec::new(
                stack(1),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(cmvs_x86_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

fn executable(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}

fn strict_function_of(input: &dyn ScanInput, signature: &str) -> Option<usize> {
    let pattern = BytePattern::must_parse(signature);
    let (range, offset) =
        executable(input).find_map(|range| Some((range, pattern.find(&range.bytes)?)))?;
    let address = range.base.checked_add(offset)?;
    find_enclosing_aligned_function_strict(range, address, MAX_FUNCTION_SIZE)
}

fn h2(input: &dyn ScanInput) -> Option<usize> {
    let signature = BytePattern::must_parse(H2_SIGNATURE);
    let check = BytePattern::must_parse(H2_CHECK);
    executable(input).find_map(|range| {
        signature.scan(&range.bytes).into_iter().find_map(|offset| {
            let address = range.base.checked_add(offset)?;
            let function = find_enclosing_aligned_function(range, address, MAX_FUNCTION_SIZE)?;
            let end = range.bytes.len().min(offset.saturating_add(H2_CHECK_SPAN));
            check.find(&range.bytes[offset..end])?;
            Some(function)
        })
    })
}

fn glyph_function(input: &dyn ScanInput, glyph: usize) -> Option<usize> {
    let called = executable(input).find_map(|range| {
        find_multi_caller_address(
            (range, input.readable_main_ranges()),
            Architecture::X86,
            glyph,
            &CALLER_SIGNATURES,
            CALLER_SEARCH_SIZE,
            0,
        )
    });
    called.or_else(|| {
        let main = input.readable_main_ranges();
        let slot = find_import_entry(main, main_module_base(main)?, glyph)?;
        executable(input).find_map(|range| {
            let reference = find_iat_call_or_mov(range, slot, None)
                .or_else(|| find_iat_call_or_mov(range, slot, Some(0x11)))?;
            find_enclosing_aligned_function(range, reference, MAX_FUNCTION_SIZE)
        })
    })
}

fn character_hook(input: &dyn ScanInput, glyph: usize) -> Option<HookCandidate> {
    let mut address = glyph_function(input, glyph)?;
    let (range, mut index) = executable(input).find_map(|range| {
        let index = address.checked_sub(range.base)?;
        (index < range.bytes.len()).then_some((range, index))
    })?;
    if let Some(start) = index.checked_sub(PROLOGUE.len())
        && range.bytes[start..index] == PROLOGUE
    {
        address -= PROLOGUE.len();
        index = start;
    }
    let slot = if range.bytes[index] == 0x8b { 3 } else { 2 };
    Some(HookCandidate {
        address,
        config: HookConfig::cmvs_x86_char(slot),
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CmvsX86Adapter;

impl CmvsX86Adapter {
    pub const fn name(self) -> &'static str {
        "CMVS"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::file(EVIDENCE), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput, glyph: Option<usize>) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let embed = |name, address| HookCandidate {
            address,
            config: HookConfig::cmvs_x86_embed(name),
        };
        let mut candidates = Vec::new();
        if let Some(scenario) = SCENARIO_SIGNATURES
            .iter()
            .find_map(|signature| strict_function_of(input, signature))
        {
            candidates.push(embed("EmbedCMVS", scenario));
            if let Some(history) = strict_function_of(input, HISTORY_SIGNATURE) {
                candidates.push(embed("EmbedCMVS", history));
            }
        }
        if let Some(address) = h2(input) {
            candidates.push(embed("EmbedCMVS_2", address));
        }
        candidates.extend(glyph.and_then(|glyph| character_hook(input, glyph)));
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/cmvs_x86.rs"]
mod tests;
