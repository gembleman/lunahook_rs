use crate::ithsys::is_shiftjis_lead_byte;
use crate::protocol::TEXT_BUFFER_SIZE;
use crate::stringutils::{mask_shiftjis_trail_bytes, narrow_shiftjis_into, widen_shiftjis_into};

trait FilterUnit: Copy + PartialEq + Default {}
impl FilterUnit for u8 {}
impl FilterUnit for u16 {}

thread_local! {
    static UTF16_SCRATCH: std::cell::RefCell<Option<Vec<u16>>> =
        const { std::cell::RefCell::new(None) };
}

const MAX_RECYCLED_UNITS: usize = 64 * 1024;

fn take_u16_scratch() -> Vec<u16> {
    UTF16_SCRATCH
        .with(|slot| slot.borrow_mut().take())
        .unwrap_or_default()
}

fn recycle_u16(mut units: Vec<u16>) {
    if units.capacity() > MAX_RECYCLED_UNITS {
        return;
    }
    units.clear();
    UTF16_SCRATCH.with(|slot| {
        let mut current = slot.borrow_mut();
        if current.is_none() {
            *current = Some(units);
        }
    });
}

#[derive(Debug)]
pub struct Utf16Units {
    inner: Vec<u16>,
}

impl Utf16Units {
    pub fn into_owned(mut self) -> Vec<u16> {
        std::mem::take(&mut self.inner)
    }
}

impl std::ops::Deref for Utf16Units {
    type Target = [u16];

    fn deref(&self) -> &[u16] {
        &self.inner
    }
}

impl Clone for Utf16Units {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl PartialEq for Utf16Units {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for Utf16Units {}

impl PartialEq<Vec<u16>> for Utf16Units {
    fn eq(&self, other: &Vec<u16>) -> bool {
        self.inner == *other
    }
}

impl PartialEq<Utf16Units> for Vec<u16> {
    fn eq(&self, other: &Utf16Units) -> bool {
        *self == other.inner
    }
}

impl PartialEq<&[u16]> for Utf16Units {
    fn eq(&self, other: &&[u16]) -> bool {
        self.inner == *other
    }
}

impl PartialEq<Utf16Units> for &[u16] {
    fn eq(&self, other: &Utf16Units) -> bool {
        *self == other.inner
    }
}

impl std::ops::Drop for Utf16Units {
    fn drop(&mut self) {
        recycle_u16(std::mem::take(&mut self.inner));
    }
}

#[derive(Clone, Debug, Default)]
pub struct FilterBuffer {
    data: Vec<u8>,
    shiftjis: bool,
}

impl PartialEq for FilterBuffer {
    fn eq(&self, other: &Self) -> bool {
        self.data == other.data
    }
}

impl Eq for FilterBuffer {}

impl FilterBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut buffer = Self::new();
        buffer.assign_bytes(bytes);
        buffer
    }

    pub fn from_vec(bytes: Vec<u8>) -> Self {
        let mut buffer = Self::new();
        buffer.set_bytes(bytes);
        buffer
    }

    pub fn from_utf16(units: &[u16]) -> Self {
        Self::from_bytes(&u16_units_to_bytes(units))
    }

    pub fn set_shiftjis(&mut self, shiftjis: bool) {
        self.shiftjis = shiftjis;
    }

    pub fn assign_bytes(&mut self, bytes: &[u8]) {
        self.data.clear();
        self.data
            .extend_from_slice(&bytes[..bytes.len().min(TEXT_BUFFER_SIZE)]);
    }

    pub fn assign_vec(&mut self, bytes: Vec<u8>) {
        self.set_bytes(bytes);
    }

    pub fn assign_utf16(&mut self, units: &[u16]) {
        self.shiftjis = false;
        self.set_bytes(u16_units_to_bytes(units));
    }

    pub fn retain_range(&mut self, range: std::ops::Range<usize>) {
        self.data.truncate(range.end);
        self.data.drain(..range.start);
    }

    pub fn ascii_view(&self) -> std::borrow::Cow<'_, [u8]> {
        if self.shiftjis {
            mask_shiftjis_trail_bytes(&self.data).into()
        } else {
            self.data.as_slice().into()
        }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    pub fn as_utf16(&self) -> Utf16Units {
        let mut units = take_u16_scratch();
        units.clear();
        units.reserve(self.data.len() / 2);
        units.extend(
            self.data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
        );
        Utf16Units { inner: units }
    }

    pub fn clear(&mut self) {
        self.data.clear();
    }

    fn set_bytes(&mut self, mut bytes: Vec<u8>) {
        bytes.truncate(TEXT_BUFFER_SIZE);
        self.data = bytes;
    }

    fn with_narrow(&mut self, f: impl FnOnce(&mut Vec<u8>)) {
        let mut data = std::mem::take(&mut self.data);
        f(&mut data);
        self.set_bytes(data);
    }

    fn shiftjis_patterns<const N: usize>(&self, patterns: [&[u8]; N]) -> Option<[Vec<u16>; N]> {
        if !self.shiftjis
            || patterns
                .iter()
                .all(|pattern| pattern.iter().all(|&byte| byte < 0x40))
        {
            return None;
        }
        let wide = patterns.map(|pattern| {
            let mut units = Vec::with_capacity(pattern.len());
            widen_shiftjis_into(pattern, &mut units);
            units
        });
        let half_character = wide
            .iter()
            .flatten()
            .any(|&unit| u8::try_from(unit).is_ok_and(is_shiftjis_lead_byte));
        (!half_character).then_some(wide)
    }

    fn with_characters(&mut self, f: impl FnOnce(&mut Vec<u16>)) {
        let mut bytes = std::mem::take(&mut self.data);
        let mut units = take_u16_scratch();
        units.clear();
        widen_shiftjis_into(&bytes, &mut units);
        f(&mut units);
        bytes.clear();
        narrow_shiftjis_into(&units, &mut bytes);
        recycle_u16(units);
        self.set_bytes(bytes);
    }

    fn with_wide(&mut self, f: impl FnOnce(&mut Vec<u16>)) {
        let mut bytes = std::mem::take(&mut self.data);
        let mut units = take_u16_scratch();
        units.clear();
        units.extend(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
        );
        f(&mut units);
        bytes.clear();
        bytes.reserve(units.len() * 2);
        for unit in &units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        recycle_u16(units);
        self.set_bytes(bytes);
    }
}

fn u16_units_to_bytes(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len() * 2);
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

trait FindFirst: FilterUnit {
    fn find_first(haystack: &[Self], needle: Self) -> Option<usize>;
}

impl FindFirst for u8 {
    fn find_first(haystack: &[u8], needle: u8) -> Option<usize> {
        memchr::memchr(needle, haystack)
    }
}

impl FindFirst for u16 {
    fn find_first(haystack: &[u16], needle: u16) -> Option<usize> {
        haystack.iter().position(|&unit| unit == needle)
    }
}

fn find_chr<T: FilterUnit + FindFirst>(
    units: &[T],
    target: T,
    stop_at_zero: bool,
) -> Option<usize> {
    if !stop_at_zero {
        return T::find_first(units, target);
    }

    let limit = units
        .iter()
        .position(|&unit| unit == T::default())
        .unwrap_or(units.len());
    T::find_first(&units[..limit], target)
}

trait SearchSet: FilterUnit {
    type Set;

    fn build(set: &[Self]) -> Self::Set;

    fn contains(set: &Self::Set, unit: Self) -> bool;
}

impl SearchSet for u8 {
    type Set = [bool; 256];

    fn build(set: &[u8]) -> [bool; 256] {
        let mut table = [false; 256];
        for &byte in set {
            table[byte as usize] = true;
        }
        table
    }

    fn contains(table: &[bool; 256], unit: u8) -> bool {
        table[unit as usize]
    }
}

impl SearchSet for u16 {
    type Set = Vec<u16>;

    fn build(set: &[u16]) -> Vec<u16> {
        let mut sorted = set.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        sorted
    }

    fn contains(sorted: &Vec<u16>, unit: u16) -> bool {
        sorted.binary_search(&unit).is_ok()
    }
}

fn find_any<T: SearchSet>(units: &[T], set: &T::Set) -> Option<usize> {
    let limit = units
        .iter()
        .position(|&unit| unit == T::default())
        .unwrap_or(units.len());
    for (index, &unit) in units[..limit].iter().enumerate() {
        if T::contains(set, unit) {
            return Some(index);
        }
    }
    None
}

fn find_sub<T: FilterUnit + FindFirst>(units: &[T], pat: &[T]) -> Option<usize> {
    if pat.is_empty() {
        return None;
    }
    let zero = T::default();
    let n = units.len();
    let rlen = pat.len();
    let start_limit = units.iter().position(|&unit| unit == zero).unwrap_or(n);
    if pat.contains(&zero) {
        let mut i = 0;
        while i < n {
            if units[i] == zero {
                return None;
            }
            if n - i < rlen {
                return None;
            }
            if units[i..i + rlen] == *pat {
                return Some(i);
            }
            i += 1;
        }
        return None;
    }

    let mut i = 0;
    while i + rlen <= start_limit {
        if units[i..i + rlen] == *pat {
            return Some(i);
        }
        i += 1 + T::find_first(&units[i + 1..start_limit], pat[0])?;
    }
    None
}

fn char_replacer<T: FilterUnit>(units: &mut [T], from: T, to: T) {
    for u in units.iter_mut() {
        if *u == from {
            *u = to;
        }
    }
}

fn char_filter<T: FilterUnit + FindFirst>(units: &mut Vec<T>, ch: T, stop_at_zero: bool) {
    let len = units.len();
    let mut write = 0usize;
    let mut read = 0usize;
    while read < len {
        match find_chr(&units[read..len], ch, stop_at_zero) {
            Some(offset) => {
                units.copy_within(read..read + offset, write);
                write += offset;
                read += offset + 1;
            }
            None => {
                units.copy_within(read..len, write);
                write += len - read;
                break;
            }
        }
    }
    units.truncate(write);
}

fn chars_filter<T: SearchSet>(units: &mut Vec<T>, chars: &[T]) {
    let set = T::build(chars);
    let len = units.len();
    let mut write = 0usize;
    let mut read = 0usize;
    while read < len {
        match find_any(&units[read..len], &set) {
            Some(offset) => {
                units.copy_within(read..read + offset, write);
                write += offset;
                read += offset + 1;
            }
            None => {
                units.copy_within(read..len, write);
                write += len - read;
                break;
            }
        }
    }
    units.truncate(write);
}

fn string_filter<T: FilterUnit + FindFirst>(units: &mut Vec<T>, remove: &[T]) {
    if remove.is_empty() {
        return;
    }
    let len = units.len();
    let mut write = 0usize;
    let mut read = 0usize;
    while read < len {
        match find_sub(&units[read..len], remove) {
            Some(offset) => {
                units.copy_within(read..read + offset, write);
                write += offset;
                read += offset + remove.len();
            }
            None => {
                units.copy_within(read..len, write);
                write += len - read;
                break;
            }
        }
    }
    units.truncate(write);
}

fn string_filter_between<T: FilterUnit + FindFirst>(units: &mut Vec<T>, fr: &[T], to: &[T]) {
    if fr.is_empty() || to.is_empty() {
        return;
    }
    let len = units.len();
    let mut write = 0usize;
    let mut read = 0usize;
    while read < len {
        match find_sub(&units[read..len], fr) {
            None => {
                units.copy_within(read..len, write);
                write += len - read;
                break;
            }
            Some(offset) => {
                let opener = read + offset;

                let tail = match find_sub(&units[opener + fr.len()..len], to) {
                    Some(to_offset) => opener + fr.len() + to_offset + to.len(),
                    None => {
                        units.copy_within(read..len, write);
                        write += len - read;
                        break;
                    }
                };

                units.copy_within(read..opener, write);
                write += opener - read;
                read = tail;
            }
        }
    }
    units.truncate(write);
}

fn string_char_replacer<T: FilterUnit + FindFirst>(units: &mut Vec<T>, src: &[T], ch: T) {
    if src.is_empty() {
        return;
    }
    let len = units.len();
    let mut write = 0usize;
    let mut read = 0usize;
    while read < len {
        match find_sub(&units[read..len], src) {
            Some(offset) => {
                let opener = read + offset;
                units.copy_within(read..opener, write);
                write += opener - read;
                units[write] = ch;
                write += 1;
                read = opener + src.len();
            }
            None => {
                units.copy_within(read..len, write);
                write += len - read;
                break;
            }
        }
    }
    units.truncate(write);
}

fn string_replacer<T: FilterUnit + FindFirst>(units: &mut Vec<T>, src: &[T], dst: &[T]) {
    if src.is_empty() {
        return;
    }

    if find_sub(units, src).is_none() {
        return;
    }

    let len = units.len();
    let mut out = Vec::with_capacity(len);
    let mut read = 0usize;
    while let Some(offset) = find_sub(&units[read..len], src) {
        out.extend_from_slice(&units[read..read + offset]);
        out.extend_from_slice(dst);
        read += offset + src.len();
    }
    out.extend_from_slice(&units[read..len]);
    *units = out;
}

pub fn char_replacer_bytes(buf: &mut FilterBuffer, from: u8, to: u8) {
    match buf.shiftjis_patterns([&[from]]) {
        Some([from]) => {
            buf.with_characters(|d| char_replacer(d.as_mut_slice(), from[0], u16::from(to)));
        }
        None => buf.with_narrow(|d| char_replacer(d.as_mut_slice(), from, to)),
    }
}

pub fn char_map_bytes(buf: &mut FilterBuffer, map: &[(u8, u8)]) {
    let mapped = |unit: u16| {
        map.iter()
            .find(|&&(from, _)| u16::from(from) == unit)
            .map(|&(_, to)| to)
    };
    if buf.shiftjis {
        buf.with_characters(|units| {
            for unit in units {
                *unit = mapped(*unit).map_or(*unit, u16::from);
            }
        });
    } else {
        buf.with_narrow(|bytes| {
            for byte in bytes {
                *byte = mapped(u16::from(*byte)).unwrap_or(*byte);
            }
        });
    }
}

pub fn char_replacer_utf16(buf: &mut FilterBuffer, from: u16, to: u16) {
    let original_len = buf.data.len();
    let trailing_odd_byte = (original_len % 2 == 1).then(|| buf.data[original_len - 1]);
    let mut units = take_u16_scratch();
    units.clear();
    units.extend(
        buf.data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
    );
    char_replacer(units.as_mut_slice(), from, to);

    let mut out = std::mem::take(&mut buf.data);
    out.clear();
    out.reserve(units.len() * 2);
    for &unit in &units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    recycle_u16(units);
    if let Some(byte) = trailing_odd_byte {
        out.push(byte);
    }
    debug_assert_eq!(out.len(), original_len);
    buf.data = out;
}

pub fn char_filter_bytes(buf: &mut FilterBuffer, ch: u8) {
    match buf.shiftjis_patterns([&[ch]]) {
        Some([ch]) => buf.with_characters(|d| char_filter(d, ch[0], false)),
        None => buf.with_narrow(|d| char_filter(d, ch, false)),
    }
}

pub fn char_filter_utf16(buf: &mut FilterBuffer, ch: u16) {
    buf.with_wide(|d| char_filter(d, ch, true));
}

pub fn chars_filter_bytes(buf: &mut FilterBuffer, chars: &[u8]) {
    match buf.shiftjis_patterns([chars]) {
        Some([chars]) => buf.with_characters(|d| chars_filter(d, &chars)),
        None => buf.with_narrow(|d| chars_filter(d, chars)),
    }
}

pub fn chars_filter_utf16(buf: &mut FilterBuffer, chars: &[u16]) {
    buf.with_wide(|d| chars_filter(d, chars));
}

pub fn string_filter_bytes(buf: &mut FilterBuffer, remove: &[u8]) {
    match buf.shiftjis_patterns([remove]) {
        Some([remove]) => buf.with_characters(|d| string_filter(d, &remove)),
        None => buf.with_narrow(|d| string_filter(d, remove)),
    }
}

pub fn string_filter_utf16(buf: &mut FilterBuffer, remove: &[u16]) {
    buf.with_wide(|d| string_filter(d, remove));
}

pub fn string_filter_between_bytes(buf: &mut FilterBuffer, fr: &[u8], to: &[u8]) {
    match buf.shiftjis_patterns([fr, to]) {
        Some([fr, to]) => buf.with_characters(|d| string_filter_between(d, &fr, &to)),
        None => buf.with_narrow(|d| string_filter_between(d, fr, to)),
    }
}

pub fn string_filter_between_utf16(buf: &mut FilterBuffer, fr: &[u16], to: &[u16]) {
    buf.with_wide(|d| string_filter_between(d, fr, to));
}

pub fn string_char_replacer_bytes(buf: &mut FilterBuffer, src: &[u8], ch: u8) {
    match buf.shiftjis_patterns([src]) {
        Some([src]) => buf.with_characters(|d| string_char_replacer(d, &src, u16::from(ch))),
        None => buf.with_narrow(|d| string_char_replacer(d, src, ch)),
    }
}

pub fn string_char_replacer_utf16(buf: &mut FilterBuffer, src: &[u16], ch: u16) {
    buf.with_wide(|d| string_char_replacer(d, src, ch));
}

pub fn string_replacer_bytes(buf: &mut FilterBuffer, src: &[u8], dst: &[u8]) {
    match buf.shiftjis_patterns([src, dst]) {
        Some([src, dst]) => buf.with_characters(|d| string_replacer(d, &src, &dst)),
        None => buf.with_narrow(|d| string_replacer(d, src, dst)),
    }
}

pub fn string_replacer_utf16(buf: &mut FilterBuffer, src: &[u16], dst: &[u16]) {
    buf.with_wide(|d| string_replacer(d, src, dst));
}

pub fn new_line_char_filter_a(buf: &mut FilterBuffer) {
    char_filter_bytes(buf, b'\n');
}

pub fn new_line_char_filter_w(buf: &mut FilterBuffer) {
    char_filter_utf16(buf, u16::from(b'\n'));
}

pub fn new_line_char_to_space_a(buf: &mut FilterBuffer) {
    char_replacer_bytes(buf, b'\n', b' ');
}

pub fn new_line_char_to_space_w(buf: &mut FilterBuffer) {
    char_replacer_utf16(buf, u16::from(b'\n'), u16::from(b' '));
}

pub fn all_ascii_bytes(bytes: &[u8]) -> bool {
    bytes.is_ascii()
}

pub fn all_ascii_utf16(units: &[u16]) -> bool {
    units.iter().all(|&u| u <= 127)
}

pub fn all_ascii_utf16_bytes(bytes: &[u8]) -> bool {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .all(|pair| pair[1] == 0 && pair[0] <= 127)
}

pub fn all_ascii_filter_bytes(buf: &mut FilterBuffer) {
    if all_ascii_bytes(buf.as_bytes()) {
        buf.clear();
    }
}

pub fn all_ascii_filter_utf16(buf: &mut FilterBuffer) {
    if all_ascii_utf16_bytes(buf.as_bytes()) {
        buf.clear();
    }
}

fn utf8_char_len(byte0: u8, rest: &[u8]) -> usize {
    if byte0 & 0x80 == 0 {
        1
    } else if byte0 & 0xE0 == 0xC0 {
        if rest.first().is_some_and(|&b| b & 0xC0 == 0x80) {
            2
        } else {
            0
        }
    } else if byte0 & 0xF0 == 0xE0 {
        if rest.len() >= 2 && rest[..2].iter().all(|&b| b & 0xC0 == 0x80) {
            3
        } else {
            0
        }
    } else if byte0 & 0xF8 == 0xF0 {
        if rest.len() >= 3 && rest[..3].iter().all(|&b| b & 0xC0 == 0x80) {
            4
        } else {
            0
        }
    } else {
        0
    }
}

pub fn is_valid_utf8(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        let l = utf8_char_len(bytes[i], &bytes[i + 1..]);
        if l == 0 {
            break;
        }
        i += l;
    }
    i == bytes.len()
}

pub fn is_utf8(buf: &FilterBuffer) -> bool {
    is_valid_utf8(buf.as_bytes())
}

pub static KATAKANA_MAP: &[(char, char)] = &[
    ('｢', '「'),
    ('｣', '」'),
    ('ｧ', 'ぁ'),
    ('ｨ', 'ぃ'),
    ('ｩ', 'ぅ'),
    ('ｪ', 'ぇ'),
    ('ｫ', 'ぉ'),
    ('ｬ', 'ゃ'),
    ('ｭ', 'ゅ'),
    ('ｮ', 'ょ'),
    ('ｱ', 'あ'),
    ('ｲ', 'い'),
    ('ｳ', 'う'),
    ('ｴ', 'え'),
    ('ｵ', 'お'),
    ('ｶ', 'か'),
    ('ｷ', 'き'),
    ('ｸ', 'く'),
    ('ｹ', 'け'),
    ('ｺ', 'こ'),
    ('ｻ', 'さ'),
    ('ｼ', 'し'),
    ('ｽ', 'す'),
    ('ｾ', 'せ'),
    ('ｿ', 'そ'),
    ('ﾀ', 'た'),
    ('ﾁ', 'ち'),
    ('ﾂ', 'つ'),
    ('ﾃ', 'て'),
    ('ﾄ', 'と'),
    ('ﾅ', 'な'),
    ('ﾆ', 'に'),
    ('ﾇ', 'ぬ'),
    ('ﾈ', 'ね'),
    ('ﾉ', 'の'),
    ('ﾊ', 'は'),
    ('ﾋ', 'ひ'),
    ('ﾌ', 'ふ'),
    ('ﾍ', 'へ'),
    ('ﾎ', 'ほ'),
    ('ﾏ', 'ま'),
    ('ﾐ', 'み'),
    ('ﾑ', 'む'),
    ('ﾒ', 'め'),
    ('ﾓ', 'も'),
    ('ﾔ', 'や'),
    ('ﾕ', 'ゆ'),
    ('ﾖ', 'よ'),
    ('ﾗ', 'ら'),
    ('ﾘ', 'り'),
    ('ﾙ', 'る'),
    ('ﾚ', 'れ'),
    ('ﾛ', 'ろ'),
    ('ﾜ', 'わ'),
    ('ｦ', 'を'),
    ('ﾝ', 'ん'),
    ('ｰ', 'ー'),
    ('ｯ', 'っ'),
    ('､', '、'),
    ('?', '？'),
    ('｡', '。'),
    ('!', '！'),
    ('○', '〇'),
    ('･', '…'),
    ('ﾟ', '？'),
    ('ﾞ', '！'),
];

static KATAKANA_MAP_SORTED: std::sync::LazyLock<Vec<(char, char)>> =
    std::sync::LazyLock::new(|| {
        let mut table = KATAKANA_MAP.to_vec();
        table.sort_by_key(|&(from, _)| from);
        table
    });

pub fn remap_katakana(input: &str) -> String {
    let table = &*KATAKANA_MAP_SORTED;
    input
        .chars()
        .map(|c| {
            table
                .binary_search_by(|&(from, _)| from.cmp(&c))
                .ok()
                .map_or(c, |index| table[index].1)
        })
        .collect()
}

#[cfg(test)]
#[path = "../tests/unit/filters.rs"]
mod tests;
