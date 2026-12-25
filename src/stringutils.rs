use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use regex::bytes;

use crate::dyncodec::CodepageConverter;
use crate::ithsys::is_shiftjis_lead_byte;
use crate::params::{HookParam, HookType};

type CachedBytes = HashMap<String, Arc<bytes::Regex>>;
type CachedWide = HashMap<String, Arc<regex::Regex>>;

static SUB_BYTES_CACHE: LazyLock<Mutex<CachedBytes>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static MATCH_BYTES_CACHE: LazyLock<Mutex<CachedBytes>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static SUB_UTF16_CACHE: LazyLock<Mutex<CachedWide>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static MATCH_UTF16_CACHE: LazyLock<Mutex<CachedWide>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static SEARCH_BYTES_CACHE: LazyLock<Mutex<CachedBytes>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static SEARCH_UTF16_CACHE: LazyLock<Mutex<CachedWide>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn cached_bytes_regex(
    cache: &Mutex<CachedBytes>,
    op: &str,
    pattern: &str,
    anchor: bool,
    unicode_off: bool,
) -> Arc<bytes::Regex> {
    let mut cache = cache
        .lock()
        .unwrap_or_else(|_| panic!("re::{op} bytes cache poisoned"));
    cache
        .entry(pattern.to_owned())
        .or_insert_with(|| {
            let anchored = if anchor {
                format!("^(?:{pattern})$")
            } else {
                pattern.to_owned()
            };
            let built = if unicode_off {
                bytes::RegexBuilder::new(&anchored).unicode(false).build()
            } else {
                bytes::Regex::new(&anchored)
            };
            Arc::new(
                built
                    .unwrap_or_else(|_| panic!("re::{op}: invalid ECMAScript pattern {pattern:?}")),
            )
        })
        .clone()
}

fn cached_utf16_regex(
    cache: &Mutex<CachedWide>,
    op: &str,
    pattern: &str,
    anchor: bool,
) -> Arc<regex::Regex> {
    let mut cache = cache
        .lock()
        .unwrap_or_else(|_| panic!("re::{op} utf16 cache poisoned"));
    cache
        .entry(pattern.to_owned())
        .or_insert_with(|| {
            let anchored = if anchor {
                format!("^(?:{pattern})$")
            } else {
                pattern.to_owned()
            };
            Arc::new(
                regex::Regex::new(&anchored)
                    .unwrap_or_else(|_| panic!("re::{op}: invalid ECMAScript pattern {pattern:?}")),
            )
        })
        .clone()
}

fn cached_sub_bytes_regex(pattern: &str) -> Arc<bytes::Regex> {
    cached_bytes_regex(&SUB_BYTES_CACHE, "sub", pattern, false, true)
}

fn cached_sub_utf16_regex(pattern: &str) -> Arc<regex::Regex> {
    cached_utf16_regex(&SUB_UTF16_CACHE, "sub", pattern, false)
}

fn cached_match_bytes_regex(pattern: &str) -> Arc<bytes::Regex> {
    cached_bytes_regex(&MATCH_BYTES_CACHE, "match", pattern, true, false)
}

fn cached_match_utf16_regex(pattern: &str) -> Arc<regex::Regex> {
    cached_utf16_regex(&MATCH_UTF16_CACHE, "match", pattern, true)
}

fn cached_search_bytes_regex(pattern: &str) -> Arc<bytes::Regex> {
    cached_bytes_regex(&SEARCH_BYTES_CACHE, "search", pattern, false, true)
}

fn cached_search_utf16_regex(pattern: &str) -> Arc<regex::Regex> {
    cached_utf16_regex(&SEARCH_UTF16_CACHE, "search", pattern, false)
}

pub fn re_sub_bytes(input: &[u8], pattern: &str, as_: &str) -> Vec<u8> {
    let regex = cached_sub_bytes_regex(pattern);
    regex.replace_all(input, as_.as_bytes()).into_owned()
}

pub fn re_sub_ansi(
    input: &[u8],
    hp: &HookParam,
    pattern: &str,
    kept_group: Option<usize>,
) -> Vec<u8> {
    let regex = cached_sub_bytes_regex(pattern);
    let haystack = if is_shiftjis_hook(hp) {
        mask_shiftjis_trail_bytes(input)
    } else {
        input.to_vec()
    };
    let mut out = Vec::with_capacity(input.len());
    let mut copied = 0;
    for captures in regex.captures_iter(&haystack) {
        let Some(whole) = captures.get(0) else {
            continue;
        };
        out.extend_from_slice(&input[copied..whole.start()]);
        if let Some(kept) = kept_group.and_then(|group| captures.get(group)) {
            out.extend_from_slice(&input[kept.range()]);
        }
        copied = whole.end();
    }
    out.extend_from_slice(&input[copied..]);
    out
}

pub(crate) fn is_shiftjis_hook(hp: &HookParam) -> bool {
    matches!(hp.codepage, 0 | 932)
        && !hp
            .flags
            .intersects(HookType::CODEC_UTF8 | HookType::CODEC_UTF16 | HookType::CODEC_UTF32)
}

pub(crate) fn mask_shiftjis_trail_bytes(input: &[u8]) -> Vec<u8> {
    let mut masked = input.to_vec();
    let mut index = 0;
    while index + 1 < masked.len() {
        if !is_shiftjis_lead_byte(masked[index]) {
            index += 1;
            continue;
        }
        if (0x40..=0x7e).contains(&masked[index + 1]) {
            masked[index + 1] = 0xff;
        }
        index += 2;
    }
    masked
}

pub(crate) fn widen_shiftjis_into(input: &[u8], units: &mut Vec<u16>) {
    units.reserve(input.len());
    let mut index = 0;
    while index < input.len() {
        let byte = input[index];
        match input.get(index + 1) {
            Some(&trail)
                if is_shiftjis_lead_byte(byte) && matches!(trail, 0x40..=0x7e | 0x80..=0xfc) =>
            {
                units.push(u16::from_be_bytes([byte, trail]));
                index += 2;
            }
            _ => {
                units.push(u16::from(byte));
                index += 1;
            }
        }
    }
}

pub(crate) fn narrow_shiftjis_into(units: &[u16], out: &mut Vec<u8>) {
    out.reserve(units.len() * 2);
    for &unit in units {
        let [lead, byte] = unit.to_be_bytes();
        if lead != 0 {
            out.push(lead);
        }
        out.push(byte);
    }
}

pub fn re_sub_utf16(input: &[u16], pattern: &str, as_: &str) -> Vec<u16> {
    let text = String::from_utf16_lossy(input);
    let regex = cached_sub_utf16_regex(pattern);
    regex.replace_all(&text, as_).encode_utf16().collect()
}

pub fn re_match_bytes(input: &[u8], pattern: &str) -> bool {
    re_match_captures_bytes(input, pattern).is_some()
}

pub fn re_match_utf16(input: &[u16], pattern: &str) -> bool {
    re_match_captures_utf16(input, pattern).is_some()
}

pub fn re_match_captures_bytes(input: &[u8], pattern: &str) -> Option<Vec<Vec<u8>>> {
    let regex = cached_match_bytes_regex(pattern);
    let captures = regex.captures(input)?;
    Some(
        (0..captures.len())
            .map(|i| {
                captures
                    .get(i)
                    .map_or_else(Vec::new, |m| m.as_bytes().to_vec())
            })
            .collect(),
    )
}

pub fn re_match_captures_utf16(input: &[u16], pattern: &str) -> Option<Vec<Vec<u16>>> {
    let text = String::from_utf16_lossy(input);
    let regex = cached_match_utf16_regex(pattern);
    let captures = regex.captures(&text)?;
    Some(
        (0..captures.len())
            .map(|i| {
                captures
                    .get(i)
                    .map_or_else(Vec::new, |m| m.as_str().encode_utf16().collect())
            })
            .collect(),
    )
}

pub fn re_search_bytes(input: &[u8], pattern: &str) -> bool {
    re_search_captures_bytes(input, pattern).is_some()
}

pub fn re_search_utf16(input: &[u16], pattern: &str) -> bool {
    re_search_captures_utf16(input, pattern).is_some()
}

pub fn re_search_captures_bytes(input: &[u8], pattern: &str) -> Option<Vec<Vec<u8>>> {
    let regex = cached_search_bytes_regex(pattern);
    let captures = regex.captures(input)?;
    Some(
        (0..captures.len())
            .map(|i| {
                captures
                    .get(i)
                    .map_or_else(Vec::new, |m| m.as_bytes().to_vec())
            })
            .collect(),
    )
}

pub fn re_search_captures_utf16(input: &[u16], pattern: &str) -> Option<Vec<Vec<u16>>> {
    let text = String::from_utf16_lossy(input);
    let regex = cached_search_utf16_regex(pattern);
    let captures = regex.captures(&text)?;
    Some(
        (0..captures.len())
            .map(|i| {
                captures
                    .get(i)
                    .map_or_else(Vec::new, |m| m.as_str().encode_utf16().collect())
            })
            .collect(),
    )
}

pub fn re_split_bytes(input: &[u8], pattern: &str) -> Vec<Vec<u8>> {
    let regex = cached_search_bytes_regex(pattern);
    let mut out = Vec::new();
    let mut last_end = 0usize;
    for m in regex.find_iter(input) {
        out.push(input[last_end..m.start()].to_vec());
        last_end = m.end();
    }
    out.push(input[last_end..].to_vec());
    out
}

pub fn re_split_utf16(input: &[u16], pattern: &str) -> Vec<Vec<u16>> {
    let text = String::from_utf16_lossy(input);
    let regex = cached_search_utf16_regex(pattern);
    let mut out: Vec<Vec<u16>> = Vec::new();
    let mut last_end = 0usize;
    for m in regex.find_iter(&text) {
        out.push(text[last_end..m.start()].encode_utf16().collect());
        last_end = m.end();
    }
    out.push(text[last_end..].encode_utf16().collect());
    out
}

pub fn stolower_bytes(s: &[u8]) -> Vec<u8> {
    s.iter().map(|b| b.to_ascii_lowercase()).collect()
}

pub fn start_with_bytes(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && &s[..prefix.len()] == prefix
}

pub fn end_with_bytes(s: &[u8], suffix: &[u8]) -> bool {
    s.len() >= suffix.len() && &s[s.len() - suffix.len()..] == suffix
}

pub fn start_with_utf16(s: &[u16], prefix: &[u16]) -> bool {
    s.len() >= prefix.len() && &s[..prefix.len()] == prefix
}

pub fn end_with_utf16(s: &[u16], suffix: &[u16]) -> bool {
    s.len() >= suffix.len() && &s[s.len() - suffix.len()..] == suffix
}

pub fn utf16_to_utf32(units: &[u16]) -> Vec<u32> {
    let mut out = Vec::with_capacity(units.len());
    let mut i = 0usize;
    while i < units.len() {
        let c = units[i];
        if c.wrapping_sub(0xd800) < 2048 {
            if c & 0xfc00 == 0xd800 && i + 1 < units.len() && units[i + 1] & 0xfc00 == 0xdc00 {
                out.push((((c as u32) << 10) + units[i + 1] as u32) - 0x35fdc00);
                i += 2;
            } else {
                i += 1;
            }
        } else {
            out.push(c as u32);
            i += 1;
        }
    }
    out
}

pub fn utf32_to_utf16(codepoints: &[u32]) -> Vec<u16> {
    let mut out = Vec::with_capacity(codepoints.len() * 2);
    for &c in codepoints {
        if c < 0x1_0000 {
            out.push(c as u16);
        } else {
            let t = c - 0x1_0000;
            let h = t.wrapping_shl(12).wrapping_shr(22);
            out.push((h + 0xd800) as u16);
            let l = t.wrapping_shl(22).wrapping_shr(22);
            out.push((l + 0xdc00) as u16);
        }
    }
    out
}

pub fn wcasta(units: &[u16]) -> Vec<u8> {
    units.iter().map(|&unit| unit as u8).collect()
}

pub fn acastw(bytes: &[u8]) -> Vec<u16> {
    bytes.iter().map(|&byte| byte as u16).collect()
}

fn find_subslice<T: PartialEq>(haystack: &[T], needle: &[T]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub fn str_split_bytes(s: &[u8], delim: &[u8]) -> Vec<Vec<u8>> {
    str_split_units(s, delim)
}

pub fn str_split_utf16(s: &[u16], delim: &[u16]) -> Vec<Vec<u16>> {
    str_split_units(s, delim)
}

fn str_split_units<T: PartialEq + Copy>(s: &[T], delim: &[T]) -> Vec<Vec<T>> {
    if delim.is_empty() {
        return vec![s.to_vec()];
    }
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(pos) = find_subslice(rest, delim) {
        out.push(rest[..pos].to_vec());
        rest = &rest[pos + delim.len()..];
    }
    out.push(rest.to_vec());
    out
}

pub fn str_replace_bytes(s: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    str_replace_units(s, old, new)
}

pub(crate) fn str_replace_shiftjis(s: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let widen = |bytes: &[u8]| {
        let mut characters = Vec::new();
        widen_shiftjis_into(bytes, &mut characters);
        characters
    };
    let replaced = str_replace_units(&widen(s), &widen(old), &widen(new));
    let mut out = Vec::new();
    narrow_shiftjis_into(&replaced, &mut out);
    out
}

pub fn str_replace_utf16(s: &[u16], old: &[u16], new: &[u16]) -> Vec<u16> {
    str_replace_units(s, old, new)
}

pub fn str_replace_utf32(s: &[u32], old: &[u32], new: &[u32]) -> Vec<u32> {
    str_replace_units(s, old, new)
}

fn str_replace_units<T: PartialEq + Copy>(s: &[T], old: &[T], new: &[T]) -> Vec<T> {
    if old.is_empty() {
        return s.to_vec();
    }
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = find_subslice(rest, old) {
        out.extend_from_slice(&rest[..pos]);
        out.extend_from_slice(new);
        rest = &rest[pos + old.len()..];
    }
    out.extend_from_slice(rest);
    out
}

pub fn commonparse_string(
    data: &[u8],
    flags: HookType,
    codepage: u32,
    default_codepage: u32,
    convert: &dyn CodepageConverter,
) -> Option<Vec<u16>> {
    if flags.intersects(HookType::CODEC_UTF16) {
        return Some(
            data.as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect(),
        );
    }
    if flags.intersects(HookType::CODEC_UTF32) {
        let t32: Vec<u32> = data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_le_bytes(*word))
            .collect();
        return Some(utf32_to_utf16(&t32));
    }
    let effective = if flags.intersects(HookType::CODEC_UTF8) {
        crate::protocol::CP_UTF8
    } else if codepage != 0 {
        codepage
    } else {
        default_codepage
    };
    convert.to_wide(effective, data)
}

#[cfg(test)]
#[path = "../tests/unit/stringutils.rs"]
mod tests;
