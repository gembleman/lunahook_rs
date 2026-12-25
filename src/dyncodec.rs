fn is_lead_byte(ch: u8) -> bool {
    ch > 127 && !(0xa1..=0xdf).contains(&ch)
}

pub fn next_char(bytes: &[u8], cur: usize) -> usize {
    let cur = cur.min(bytes.len());
    if cur >= bytes.len() {
        return cur;
    }
    if cur + 1 >= bytes.len() {
        return cur + 1;
    }
    if !is_lead_byte(bytes[cur]) {
        cur + 1
    } else {
        cur + 2
    }
}

pub fn prev_char(bytes: &[u8], cur: usize, begin: usize) -> usize {
    if cur <= begin {
        return cur;
    }

    if cur == bytes.len() || cur == begin + 1 {
        return cur.saturating_sub(1);
    }
    if is_lead_byte(bytes[cur]) {
        return cur - 2;
    }
    if !is_lead_byte(bytes[cur - 1]) {
        return cur - 1;
    }
    if cur < begin + 3 {
        return cur.saturating_sub(2);
    }
    if !is_lead_byte(bytes[cur - 3]) {
        return cur - 2;
    }
    let mut p = cur - 1;
    while p > begin && is_lead_byte(bytes[p]) {
        p -= 1;
    }
    let mut dist = cur - p;
    if !is_lead_byte(bytes[p]) {
        dist += 1;
    }
    cur - 2 + (dist % 2)
}

pub trait CodepageConverter {
    fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>>;

    #[allow(clippy::wrong_self_convention)]
    fn from_wide(&self, codepage: u32, text: &[u16]) -> Vec<u8>;

    fn get_acp(&self) -> u32;
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DynamicShiftJisCodec {
    codepage: u32,
    minimum_second_byte: u32,
    text: Vec<u16>,

    index_of: std::collections::HashMap<u16, usize>,

    encodable_memo: std::collections::HashMap<u16, Option<Vec<u8>>>,
}

fn row_width(minimum_second_byte: u32) -> u32 {
    (4u32 * 16 + 4 - 1).saturating_sub(minimum_second_byte)
}

fn tail_width(minimum_second_byte: u32) -> u32 {
    (256u32 - 1).saturating_sub(minimum_second_byte)
}

impl DynamicShiftJisCodec {
    pub fn new(codepage: u32) -> Self {
        Self {
            codepage,
            ..Self::default()
        }
    }

    pub fn capacity(&self) -> usize {
        (row_width(self.minimum_second_byte) * (3 * 16 - 1)
            + tail_width(self.minimum_second_byte) * (16 + 2)) as usize
    }

    pub fn size(&self) -> usize {
        self.text.len()
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn is_full(&self) -> bool {
        self.text.len() >= self.capacity()
    }

    pub fn minimum_second_byte(&self) -> u32 {
        self.minimum_second_byte
    }

    pub fn set_minimum_second_byte(&mut self, value: u32) -> bool {
        const MAX_MINIMUM_SECOND_BYTE: u32 = 4 * 16 + 4 - 2;
        if value > MAX_MINIMUM_SECOND_BYTE {
            return false;
        }
        self.minimum_second_byte = value;
        true
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.index_of.clear();
    }

    pub fn encode_std(&mut self, text: &[u16], convert: &dyn CodepageConverter) -> (Vec<u8>, bool) {
        if self.codepage == 0 {
            return (convert.from_wide(convert.get_acp(), text), false);
        }
        let mut ret = Vec::with_capacity(text.len());
        let mut dynamic = false;
        for &ch in text {
            if ch <= 127 {
                ret.push(ch as u8);
                continue;
            }

            let standard = match self.encodable_memo.get(&ch) {
                Some(cached) => cached.clone(),
                None => {
                    let bytes = convert.from_wide(self.codepage, &[ch]);
                    let round_trips = convert
                        .to_wide(self.codepage, &bytes)
                        .is_some_and(|re| re.as_slice() == [ch]);
                    let probed = round_trips.then_some(bytes);
                    self.encodable_memo.insert(ch, probed.clone());
                    probed
                }
            };
            if let Some(bytes) = standard {
                ret.extend(bytes);
            } else {
                let data = self.encode_char_std(ch);
                if !data.is_empty() {
                    dynamic = true;
                }
                ret.extend(data);
            }
        }
        (ret, dynamic)
    }

    pub fn encode_char_std(&mut self, ch: u16) -> Vec<u8> {
        let min_sb = self.minimum_second_byte;
        let w = row_width(min_sb);
        let t = tail_width(min_sb);

        let mut index = self.index_of.get(&ch).copied();
        if index.is_none() {
            if self.is_full() {
                return Vec::new();
            }
            index = Some(self.text.len());
            self.text.push(ch);
            self.index_of.insert(ch, index.expect("index set above"));
        }
        let mut i = index.expect("index set above") as u32;

        if i < 31 * w {
            let v1 = i / w + 0x81;
            let v2 = normalized_second(i % w + 1 + min_sb);
            return vec![v1 as u8, v2];
        }
        i -= 31 * w;

        if i < 16 * w {
            let v1 = i / w + 0xe0;
            let v2 = normalized_second(i % w + 1 + min_sb);
            return vec![v1 as u8, v2];
        }
        i -= 16 * w;

        if i < t {
            return vec![0x80, (i % t + 1 + min_sb) as u8];
        }
        i -= t;

        if i < t {
            return vec![0xa0, (i % t + 1 + min_sb) as u8];
        }
        i -= t;

        if i < 16 * t {
            return vec![(i / t + 0xf0) as u8, (i % t + 1 + min_sb) as u8];
        }

        Vec::new()
    }

    pub fn decode_char(&self, ch1: u8, ch2: u8) -> Option<u16> {
        if self.text.is_empty() {
            return None;
        }
        let min_sb = self.minimum_second_byte;
        if min_sb != 0 && (ch2 as u32) < min_sb {
            return None;
        }
        let w = row_width(min_sb);
        let t = tail_width(min_sb);

        let second = |value: u32| -> Option<i64> {
            let v = value as i64 - 1 - min_sb as i64;
            (v >= 0).then_some(v)
        };
        let index: i64 = match ch1 {
            0x81..=0x9f => {
                let ch2 = second(unnormalized_second(ch2))?;
                (ch1 as i64 - 0x81) * w as i64 + ch2
            }
            0xe0..=0xef => {
                let ch2 = second(unnormalized_second(ch2))?;
                (ch1 as i64 - 0xe0) * w as i64 + ch2 + 31 * w as i64
            }
            0x80 => second(ch2 as u32)? + 47 * w as i64,
            0xa0 => second(ch2 as u32)? + 47 * w as i64 + t as i64,
            0xf0..=0xff => {
                second(ch2 as u32)? + (ch1 as i64 - 0xf0) * t as i64 + 47 * w as i64 + 2 * t as i64
            }
            _ => return None,
        };
        self.text.get(index as usize).copied()
    }

    pub fn decode(&self, data: &[u8], convert: &dyn CodepageConverter) -> (Vec<u16>, bool) {
        if self.codepage == 0 {
            return (convert.to_wide(0, data).unwrap_or_default(), false);
        }
        if self.text.is_empty() {
            return (
                convert.to_wide(self.codepage, data).unwrap_or_default(),
                false,
            );
        }

        let mut ret = Vec::with_capacity(data.len());
        let mut dynamic = false;
        let mut i = 0usize;
        while i < data.len() {
            let ch = data[i];
            if ch <= 127 {
                let end = i + ascii_run_len(&data[i..]);
                ret.extend(data[i..end].iter().map(|&byte| byte as u16));
                i = end;
            } else if (0xa1..=0xdf).contains(&ch) {
                let end = i + halfwidth_run_len(&data[i..]);
                for &byte in &data[i..end] {
                    if let Some(wide) = convert.to_wide(self.codepage, &[byte]) {
                        ret.extend(wide);
                    }
                }
                i = end;
            } else {
                if i + 1 == data.len() {
                    break;
                }
                let ch2 = data[i + 1];
                i += 2;
                if is_standard_pair(ch, ch2) {
                    let start = i - 2;
                    while i + 2 <= data.len() && is_standard_pair(data[i], data[i + 1]) {
                        i += 2;
                    }
                    match convert.to_wide(self.codepage, &data[start..i]) {
                        Some(wide) => ret.extend(wide),
                        None => {
                            let mut cursor = start;
                            while cursor < i {
                                if let Some(wide) =
                                    convert.to_wide(self.codepage, &data[cursor..cursor + 2])
                                {
                                    ret.extend(wide);
                                }
                                cursor += 2;
                            }
                        }
                    }
                } else if let Some(c) = self.decode_char(ch, ch2) {
                    ret.push(c);
                    dynamic = true;
                } else {
                    ret.push(ch as u16 + ((ch2 as u16) << 8));
                }
            }
        }
        (ret, dynamic)
    }
}

fn ascii_run_len(data: &[u8]) -> usize {
    data.iter().take_while(|&&byte| byte <= 127).count()
}

fn halfwidth_run_len(data: &[u8]) -> usize {
    data.iter()
        .take_while(|&&byte| (0xa1..=0xdf).contains(&byte))
        .count()
}

fn is_standard_pair(lead: u8, trail: u8) -> bool {
    ((0x81..=0x9f).contains(&lead) || (0xe0..=0xef).contains(&lead))
        && trail != 0x7f
        && (0x40..=0xfc).contains(&trail)
}

fn normalized_second(v: u32) -> u8 {
    let v = if v == 0x40 {
        0x7f
    } else if v >= 0x41 {
        v + (0xfd - 0x41)
    } else {
        v
    };
    v as u8
}

fn unnormalized_second(v: u8) -> u32 {
    if v == 0x7f {
        0x40
    } else if v >= 0xfd {
        (v as i32 - 0xbc) as u32
    } else {
        v as u32
    }
}

pub fn normalize_codepage(codepage: u32) -> u32 {
    const CP_THREAD_ACP: u32 = 3;
    const CP_OEMCP: u32 = 1;
    const CP_ACP: u32 = 0;
    if codepage == CP_THREAD_ACP || codepage == CP_OEMCP {
        CP_ACP
    } else {
        codepage
    }
}

#[cfg(test)]
#[path = "../tests/unit/dyncodec.rs"]
mod tests;
