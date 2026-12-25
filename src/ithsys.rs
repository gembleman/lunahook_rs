pub const WILDCARD_BYTE: u8 = 0x11;

pub fn match_pattern(data: &[u8], pattern: &[u8]) -> bool {
    if pattern.len() > data.len() {
        return false;
    }
    for (&d, &p) in data.iter().zip(pattern) {
        if d != p && p != WILDCARD_BYTE {
            return false;
        }
    }
    true
}

pub fn search_pattern(data: &[u8], pattern: &[u8]) -> usize {
    if pattern.is_empty() || pattern.len() > data.len() {
        return 0;
    }

    let limit = data.len() - pattern.len();
    for i in 0..limit {
        if match_pattern(&data[i..], pattern) {
            return i;
        }
    }
    0
}

#[rustfmt::skip]
pub const LEAD_BYTE_TABLE: [u8; 0x100] = [
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,
    2,2,2,2,2,2,2,2,2,2,2,2,2,1,1,1,
];

pub fn lead_byte_table(byte: u8) -> u8 {
    LEAD_BYTE_TABLE[byte as usize]
}

pub fn is_shiftjis_lead_byte(byte: u8) -> bool {
    (0x81..=0x9f).contains(&byte) || (0xe0..=0xfc).contains(&byte)
}

#[cfg(test)]
#[path = "../tests/unit/ithsys.rs"]
mod tests;
