use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use regex::bytes::{Regex, RegexBuilder};

use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_push_imm32_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes, string_replacer_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::{mask_shiftjis_trail_bytes, re_sub_ansi};

const FILES: &[&str] = &["CG/*.gpc", "DATA/*.gpc", "SCENARIO/*.gpc"];

const SEXFRIEND_SIG: &str = "8B 4C 24 08 57 53 56 8A 11 8B 7C 24 10 84 D2 74 ?? 8A 71 01 84 F6 74 ?? 8B F7 8B 4C 24 14 8A 07 46 38 D0 74 ?? 84 C0 74 0B";

const JOROSIN_LOG: &[u8] = b"font_no = %d\0";

static SEXFRIEND_NAME: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new("(.+)@n@L15")
        .unicode(false)
        .build()
        .expect("고정 정규식")
});

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

static SEXFRIEND_CALLS: AtomicUsize = AtomicUsize::new(0);

fn drops_this_call(counter: &AtomicUsize) -> bool {
    counter.fetch_add(1, Ordering::Relaxed) % 2 == 1
}

pub fn sexfriend_clean(text: &[u8]) -> Vec<u8> {
    const SJIS_LEFT_LENTICULAR_BRACKET: &[u8] = b"\x81\x79";
    const SJIS_RIGHT_LENTICULAR_BRACKET: &[u8] = b"\x81\x7a";
    let view = mask_shiftjis_trail_bytes(text);
    let mut named = Vec::with_capacity(text.len());
    let mut copied = 0;
    for captures in SEXFRIEND_NAME.captures_iter(&view) {
        let line = captures.get_match().range();
        let name = &captures[1];
        named.extend_from_slice(&text[copied..line.start]);
        named.extend_from_slice(SJIS_LEFT_LENTICULAR_BRACKET);
        named.extend_from_slice(&text[line.start..line.start + name.len()]);
        named.extend_from_slice(SJIS_RIGHT_LENTICULAR_BRACKET);
        copied = line.end;
    }
    named.extend_from_slice(&text[copied..]);
    let mut buffer = FilterBuffer::from_bytes(&named);
    buffer.set_shiftjis(true);
    string_filter_bytes(&mut buffer, b"@n@L15");
    string_filter_bytes(&mut buffer, b"@n");
    string_replacer_bytes(&mut buffer, b"\x87\x44", b"!!");
    buffer.into_bytes()
}

pub fn sexfriend_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if drops_this_call(&SEXFRIEND_CALLS) {
        buffer.clear();
        return;
    }
    buffer.assign_vec(sexfriend_clean(buffer.as_bytes()));
}

pub fn jorosin_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    let s = re_sub_ansi(buffer.as_bytes(), hp, "@F4@B05.*?@F0", None);
    let s = re_sub_ansi(&s, hp, "@[A-Z][0-9]+", None);
    let s = re_sub_ansi(&s, hp, "@n", None);
    buffer.assign_vec(s);
}

fn stack_config(
    name: &'static str,
    slot: usize,
    filter: fn(&mut FilterBuffer, &HookParam),
) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name,
        hook_type: HookType::FULL_STRING,
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot))),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: None,
        filter: Some(filter),
        text_fun: None,
        line_separator: &[],
    }
}

impl HookConfig {
    pub fn codepink_sexfriend() -> Self {
        stack_config("SEXFRIEND", 1, sexfriend_filter)
    }

    pub fn codepink_jorosin() -> Self {
        stack_config("JOROSIN", 3, jorosin_filter)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CodepinkAdapter;

impl CodepinkAdapter {
    pub const fn name(self) -> &'static str {
        "CODEPINK"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(FILES)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn sexfriend(input: &dyn ScanInput) -> Option<HookCandidate> {
        let pat = BytePattern::must_parse(SEXFRIEND_SIG);
        input.ranges().iter().find_map(|range| {
            let address = range.base.checked_add(pat.find(&range.bytes)?)?;
            Some(HookCandidate {
                address,
                config: HookConfig::codepink_sexfriend(),
            })
        })
    }

    fn jorosin(input: &dyn ScanInput) -> Option<HookCandidate> {
        let log = BytePattern::from_bytes_mask(JOROSIN_LOG, &vec![u8::MAX; JOROSIN_LOG.len()])
            .expect("마스크 길이가 같다");
        let string_addr = input
            .ranges()
            .iter()
            .find_map(|range| range.base.checked_add(log.find(&range.bytes)?))?;
        for range in input.ranges().iter().filter(|r| r.executable) {
            let end = range.base.checked_add(range.bytes.len())?;
            let Some(push) = find_push_imm32_in_range(range, string_addr, range.base, end) else {
                continue;
            };
            let address = find_enclosing_aligned_function(range, push, MAX_FUNCTION_SIZE)?;
            return Some(HookCandidate {
                address,
                config: HookConfig::codepink_jorosin(),
            });
        }
        None
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let candidates = [Self::sexfriend(input), Self::jorosin(input)]
            .into_iter()
            .flatten()
            .collect();
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(CodepinkAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/codepink.rs"]
mod tests;
