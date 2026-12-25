use super::{Architecture, ScanRange};
use crate::discovery::BytePattern;

pub const MAX_FUNCTION_SIZE: usize = 0x800;

fn is_function_boundary(window: [u8; 4]) -> bool {
    let [b0, b1, b2, b3] = window;

    (b0 == 0xcc && b1 == 0xcc && b2 == 0xcc && b3 == 0xcc)
        || (b0 == 0x90 && b1 == 0x90 && b2 == 0x90 && b3 == 0x90)
        || (b0 == 0xc3 && b1 == 0xcc && b2 == 0xcc && b3 == 0xcc)
        || (b0 == 0xc3 && b1 == 0x90 && b2 == 0x90 && b3 == 0x90)
        || (b0 == 0xc2 && b3 == 0xcc)
        || (b0 == 0xc2 && b3 == 0x90)
        || (b1 == 0xc3 && b2 == 0xcc && b3 == 0xcc)
        || (b1 == 0xc3 && b2 == 0x90 && b3 == 0x90)
        || (b1 == 0xc2)
        || (b2 == 0xc3 && b3 == 0xcc)
        || (b2 == 0xc3 && b3 == 0x90)
        || (b3 == 0xc3)
}

pub fn find_enclosing_aligned_function(
    range: &ScanRange,
    match_address: usize,
    back_range: usize,
) -> Option<usize> {
    let start = match_address & !0xf;
    let start_idx = start.checked_sub(range.base)?;
    if start_idx > range.bytes.len() {
        return None;
    }

    let boundary = start.wrapping_sub(back_range);
    let mut i = start;
    while i > boundary {
        let idx = i.checked_sub(range.base)?;
        if idx < 4 {
            return None;
        }
        let window: [u8; 4] = range.bytes[idx - 4..idx]
            .try_into()
            .expect("window is exactly 4 bytes");
        if is_function_boundary(window) {
            return Some(i);
        }
        i = i.wrapping_sub(0x10);
    }
    None
}

pub fn reverse_find_in_range(
    pattern: &BytePattern,
    range: &ScanRange,
    match_address: usize,
    back_range: usize,
) -> Option<usize> {
    let stop_idx = match_address.checked_sub(range.base)?;
    if stop_idx > range.bytes.len() {
        return None;
    }
    let start_abs = match_address.saturating_sub(back_range);
    let start_idx = start_abs.saturating_sub(range.base).min(stop_idx);
    let offset = pattern.rfind(&range.bytes[start_idx..stop_idx])?;
    range.base.checked_add(start_idx + offset)
}

pub fn reverse_find_in_range_aligned(
    pattern: &BytePattern,
    range: &ScanRange,
    match_address: usize,
    back_range: usize,
    offset: i64,
    checkalign: bool,
) -> Option<usize> {
    let stop_idx = match_address.checked_sub(range.base)?;
    if stop_idx > range.bytes.len() {
        return None;
    }
    let start_abs = match_address.saturating_sub(back_range);
    let start_idx = start_abs.saturating_sub(range.base).min(stop_idx);
    let window = &range.bytes[start_idx..stop_idx];

    let mut cursor = window.len();
    while cursor > 0 {
        let Some(offset_in_window) = pattern.rfind(&window[..cursor]) else {
            break;
        };
        let match_abs = range.base.checked_add(start_idx + offset_in_window)?;
        let base = i64::try_from(match_abs).ok()?;
        let ret = base.checked_add(offset)?;
        if !checkalign || (ret & 0xf) == 0 {
            return usize::try_from(ret).ok();
        }

        cursor = offset_in_window;
    }
    None
}

pub fn find_enclosing_aligned_function_strict(
    range: &ScanRange,
    match_address: usize,
    back_range: usize,
) -> Option<usize> {
    let start = match_address & !0xf;
    let start_idx = start.checked_sub(range.base)?;
    if start_idx > range.bytes.len() {
        return None;
    }
    let boundary = start.wrapping_sub(back_range);
    let mut i = start;
    while i > boundary {
        let idx = i.checked_sub(range.base)?;
        if idx < 4 {
            return None;
        }
        let window: [u8; 4] = range.bytes[idx - 4..idx]
            .try_into()
            .expect("window is exactly 4 bytes");
        let tail = u32::from_le_bytes(window);
        if matches!(tail, 0xcccc_cccc | 0x9090_9090 | 0xcccc_ccc3 | 0x9090_90c3) {
            return Some(i);
        }
        i = i.wrapping_sub(0x10);
    }
    None
}

pub fn find_xref_reverse_checkcallop(
    range: &ScanRange,
    target: usize,
    from: usize,
    to: usize,
    op: u8,
) -> Vec<usize> {
    let mut res = Vec::new();
    let range_end = range.base + range.bytes.len();

    let mut now = to.min(range_end);
    let floor = from.max(range.base);
    while now > floor {
        let calladdr = now - 5;

        if calladdr >= range.base && calladdr + 5 <= range_end {
            let rel = i32::from_le_bytes(
                range.bytes[calladdr - range.base + 1..calladdr - range.base + 5]
                    .try_into()
                    .expect("4-byte slice"),
            );
            let target_abs = now.wrapping_add(rel as i64 as usize);
            if target_abs == target && range.bytes[calladdr - range.base] == op {
                res.push(calladdr);
            }
        }
        now -= 1;
    }
    res
}

pub fn find_push_imm32_in_range(
    range: &ScanRange,
    value: usize,
    from: usize,
    to: usize,
) -> Option<usize> {
    let mut pattern = Vec::with_capacity(5);
    pattern.push(0x68);
    pattern.extend_from_slice(&(value as u32).to_le_bytes());
    let pattern = BytePattern::from_bytes_mask(&pattern, &[u8::MAX; 5])
        .expect("push imm32 pattern is 5 explicit bytes");
    let start_idx = from.saturating_sub(range.base).min(range.bytes.len());
    let stop_idx = to.saturating_sub(range.base).min(range.bytes.len());
    let offset = pattern.find(&range.bytes[start_idx..stop_idx])?;
    range.base.checked_add(start_idx + offset)
}

pub fn find_lea_addr_all_in_range(
    range: &ScanRange,
    value: usize,
    from: usize,
    to: usize,
) -> Vec<usize> {
    let mut out = Vec::new();
    let start_idx = from.saturating_sub(range.base).min(range.bytes.len());
    let stop_idx = to.saturating_sub(range.base).min(range.bytes.len());

    let mut i = start_idx;
    while i + 7 <= stop_idx {
        let bytes = &range.bytes;
        let word = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if word == 0x8d4c || word == 0x8d48 {
            let disp = u32::from_le_bytes([bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6]]);

            let refaddr = (disp as i32 as usize)
                .wrapping_add(range.base)
                .wrapping_add(i)
                .wrapping_add(7);
            if refaddr == value {
                out.push(range.base + i);
            }
        }
        i += 1;
    }
    out
}

pub const CALLER_SEARCH_SIZE: usize = MAX_FUNCTION_SIZE;

pub const MEMORY_PADDING_OFFSET: usize = 0;

const WORD_CALL: u16 = 0x15ff;

const PATTERN_SIZE: usize = 4;

#[derive(Clone, Copy)]
pub struct CallerScan<'a> {
    pub range: &'a ScanRange,
    pub slots: &'a [ScanRange],
}

impl<'a> CallerScan<'a> {
    pub fn new(range: &'a ScanRange, slots: &'a [ScanRange]) -> Self {
        Self { range, slots }
    }

    fn covers_slot(&self, slot: usize, width: usize) -> bool {
        range_covers_slot(self.range, slot, width)
            || self
                .slots
                .iter()
                .any(|range| range_covers_slot(range, slot, width))
    }

    fn read_slot(&self, slot: usize, width: usize) -> Option<usize> {
        range_read_slot(self.range, slot, width).or_else(|| {
            self.slots
                .iter()
                .find_map(|range| range_read_slot(range, slot, width))
        })
    }
}

impl<'a> From<&'a ScanRange> for CallerScan<'a> {
    fn from(range: &'a ScanRange) -> Self {
        Self::new(range, &[])
    }
}

impl<'a> From<(&'a ScanRange, &'a [ScanRange])> for CallerScan<'a> {
    fn from((range, slots): (&'a ScanRange, &'a [ScanRange])) -> Self {
        Self::new(range, slots)
    }
}

fn range_covers_slot(range: &ScanRange, slot: usize, width: usize) -> bool {
    let Some(slot_end) = slot.checked_add(width) else {
        return false;
    };
    let Some(upper) = range.base.checked_add(range.bytes.len()) else {
        return false;
    };
    slot >= range.base && slot_end <= upper
}

fn range_read_slot(range: &ScanRange, slot: usize, width: usize) -> Option<usize> {
    read_uptr(&range.bytes, slot.checked_sub(range.base)?, width)
}

pub fn sig_mask(sig: u32) -> u32 {
    let mut count = 0u32;
    let mut remaining = sig;
    while remaining != 0 {
        remaining >>= 8;
        count += 1;
    }
    let leftover = count.wrapping_sub(4);
    let shift_bytes = leftover.wrapping_neg();
    u32::MAX.wrapping_shr(shift_bytes << 3)
}

pub fn find_caller_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    sig: u32,
    reverse_length: usize,
    offset: usize,
) -> Option<usize> {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let ptr_width = match architecture {
        Architecture::X64 => 8usize,
        Architecture::X86 => 4usize,
    };
    let size = bytes.len().saturating_sub(PATTERN_SIZE);
    let mask = sig_mask(sig);
    let mut i = offset;
    while i < size {
        let word = read_at::<2>(bytes, i)?;
        if u16::from_le_bytes(word) != WORD_CALL {
            i += 1;
            continue;
        }

        let disp = u32::from_le_bytes(read_at::<4>(bytes, i + 2)?);

        let slot = match architecture {
            Architecture::X64 => range
                .base
                .checked_add(i)?
                .checked_add(6)?
                .wrapping_add_signed(disp as i32 as isize),
            Architecture::X86 => disp as usize,
        };

        if !scan.covers_slot(slot, PATTERN_SIZE) {
            i += 7;
            continue;
        }

        let Some(slot_value) = scan.read_slot(slot, ptr_width) else {
            i += 1;
            continue;
        };
        if slot_value != func_addr {
            i += 1;
            continue;
        }

        for j in ((i + 1).saturating_sub(reverse_length)..=i).rev() {
            let Some(value) = read_uptr(bytes, j, ptr_width) else {
                continue;
            };
            if (value & mask as usize) == sig as usize {
                return range.base.checked_add(j);
            }
        }
        i += 1;
    }
    None
}

const WORD_MOV_EDI_DISP: u16 = 0x3d8b;

pub fn find_multi_caller_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    sigs: &[u32],
    reverse_length: usize,
    offset: usize,
) -> Option<usize> {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let ptr_width = match architecture {
        Architecture::X64 => 8usize,
        Architecture::X86 => 4usize,
    };
    let size = bytes.len().saturating_sub(PATTERN_SIZE);
    let masks: Vec<u32> = sigs.iter().map(|&sig| sig_mask(sig)).collect();
    let mut i = offset;
    while i < size {
        let word = u16::from_le_bytes(read_at::<2>(bytes, i)?);
        if word != WORD_CALL && word != WORD_MOV_EDI_DISP {
            i += 1;
            continue;
        }

        let disp = u32::from_le_bytes(read_at::<4>(bytes, i + 2)?);

        let slot = match architecture {
            Architecture::X64 => range
                .base
                .checked_add(i)?
                .checked_add(6)?
                .wrapping_add_signed(disp as i32 as isize),
            Architecture::X86 => disp as usize,
        };

        if !scan.covers_slot(slot, PATTERN_SIZE) {
            i += 7;
            continue;
        }
        let Some(slot_value) = scan.read_slot(slot, ptr_width) else {
            i += 1;
            continue;
        };
        if slot_value != func_addr {
            i += 1;
            continue;
        }

        for j in ((i + 1).saturating_sub(reverse_length)..=i).rev() {
            let Some(value) = read_uptr(bytes, j, ptr_width) else {
                continue;
            };
            let value = value as u32;
            for (index, &sig) in sigs.iter().enumerate() {
                if (value & masks[index]) == sig {
                    return range.base.checked_add(j);
                }
            }
        }
        i += 1;
    }
    None
}

const WORD_2INT3: u32 = 0x0000_cccc;

const BYTE_INT3: u8 = 0xcc;

const WORD_JMP: u16 = 0x25ff;

pub fn find_call_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let ptr_width = match architecture {
        Architecture::X64 => 8usize,
        Architecture::X86 => 4usize,
    };

    let size = if size == 0 {
        bytes.len().saturating_sub(offset)
    } else {
        size
    };
    let upper = offset.checked_add(size)?.min(bytes.len());
    let mut i = offset;
    while i + PATTERN_SIZE < upper {
        let word = u16::from_le_bytes(read_at::<2>(bytes, i)?);
        if word != WORD_CALL {
            i += 1;
            continue;
        }
        let disp = u32::from_le_bytes(read_at::<4>(bytes, i + 2)?);
        let slot = match architecture {
            Architecture::X64 => range
                .base
                .checked_add(i)?
                .checked_add(6)?
                .wrapping_add_signed(disp as i32 as isize),
            Architecture::X86 => disp as usize,
        };
        if !scan.covers_slot(slot, ptr_width) {
            i += 1;
            continue;
        }
        let Some(slot_value) = scan.read_slot(slot, ptr_width) else {
            i += 1;
            continue;
        };
        if slot_value == func_addr {
            return range.base.checked_add(i);
        }
        i += 1;
    }
    None
}

pub fn find_last_caller_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    sig: u32,
    reverse_length: usize,
    offset: usize,
) -> Option<usize> {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let ptr_width = match architecture {
        Architecture::X64 => 8usize,
        Architecture::X86 => 4usize,
    };
    let size = bytes.len().saturating_sub(PATTERN_SIZE);
    let mask = sig_mask(sig);
    let mut ret = None;
    let mut i = offset;
    while i < size {
        let word = u16::from_le_bytes(read_at::<2>(bytes, i)?);
        if word != WORD_CALL {
            i += 1;
            continue;
        }
        let disp = u32::from_le_bytes(read_at::<4>(bytes, i + 2)?);
        let slot = match architecture {
            Architecture::X64 => range
                .base
                .checked_add(i)?
                .checked_add(6)?
                .wrapping_add_signed(disp as i32 as isize),
            Architecture::X86 => disp as usize,
        };
        if !scan.covers_slot(slot, ptr_width) {
            i += 7;
            continue;
        }
        let Some(slot_value) = scan.read_slot(slot, ptr_width) else {
            i += 1;
            continue;
        };
        if slot_value != func_addr {
            i += 1;
            continue;
        }

        for j in ((i + 1).saturating_sub(reverse_length)..=i).rev() {
            let Some(value) = read_uptr(bytes, j, ptr_width) else {
                continue;
            };
            if (value & mask as usize) == sig as usize {
                ret = Some(j);
                break;
            }
        }
        i += 1;
    }
    range.base.checked_add(ret?)
}

fn skip_int3_padding(range: &ScanRange, entry: usize) -> Option<usize> {
    let mut idx = entry.checked_sub(range.base)? + 1;
    while idx < range.bytes.len() {
        if range.bytes[idx] != BYTE_INT3 {
            return range.base.checked_add(idx);
        }
        idx += 1;
    }
    None
}

pub fn find_caller_address_after_int3<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    reverse_length: usize,
    offset: usize,
) -> Option<usize> {
    let scan = scan.into();
    let entry = find_caller_address(
        scan,
        architecture,
        func_addr,
        WORD_2INT3,
        reverse_length,
        offset,
    )?;
    skip_int3_padding(scan.range, entry)
}

pub fn find_last_caller_address_after_int3<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    reverse_length: usize,
    offset: usize,
) -> Option<usize> {
    let scan = scan.into();
    let entry = find_last_caller_address(
        scan,
        architecture,
        func_addr,
        WORD_2INT3,
        reverse_length,
        offset,
    )?;
    skip_int3_padding(scan.range, entry)
}

pub fn iter_caller_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    sig: u32,
    reverse_length: usize,
    offset: usize,
    mut callback: impl FnMut(usize, usize) -> bool,
) -> bool {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let ptr_width = match architecture {
        Architecture::X64 => 8usize,
        Architecture::X86 => 4usize,
    };
    let size = bytes.len().saturating_sub(PATTERN_SIZE);
    let mask = sig_mask(sig);
    let mut i = offset;
    while i < size {
        let Some(word) = read_at::<2>(bytes, i) else {
            return true;
        };
        if u16::from_le_bytes(word) != WORD_CALL {
            i += 1;
            continue;
        }

        let Some(disp) = read_at::<4>(bytes, i + 2) else {
            return true;
        };
        let disp = u32::from_le_bytes(disp);

        let slot = if architecture == Architecture::X64 {
            let Some(site) = range.base.checked_add(i) else {
                return true;
            };
            let Some(site) = site.checked_add(6) else {
                i += 1;
                continue;
            };
            site.wrapping_add_signed(disp as i32 as isize)
        } else {
            disp as usize
        };

        if slot.checked_add(PATTERN_SIZE).is_none() {
            i += 1;
            continue;
        }
        if !scan.covers_slot(slot, PATTERN_SIZE) {
            i += 7;
            continue;
        }

        let Some(slot_value) = scan.read_slot(slot, ptr_width) else {
            i += 1;
            continue;
        };
        if slot_value != func_addr {
            i += 1;
            continue;
        }

        for j in ((i + 1).saturating_sub(reverse_length)..=i).rev() {
            let Some(value) = read_uptr(bytes, j, ptr_width) else {
                continue;
            };
            if (value & mask as usize) == sig as usize {
                let Some(caller) = range.base.checked_add(j) else {
                    return true;
                };
                let Some(call) = range.base.checked_add(i) else {
                    return true;
                };
                if !callback(caller, call) {
                    return false;
                }
                break;
            }
        }
        i += 1;
    }
    true
}

pub fn iter_caller_address_after_int3<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    reverse_length: usize,
    offset: usize,
    mut callback: impl FnMut(usize, usize) -> bool,
) -> bool {
    let scan = scan.into();
    iter_caller_address(
        scan,
        architecture,
        func_addr,
        WORD_2INT3,
        reverse_length,
        offset,
        |addr, call| match skip_int3_padding(scan.range, addr) {
            Some(skipped) => callback(skipped, call),
            None => true,
        },
    )
}

pub fn find_jump_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let ptr_width = match architecture {
        Architecture::X64 => 8usize,
        Architecture::X86 => 4usize,
    };
    let size = if size == 0 {
        bytes.len().saturating_sub(offset)
    } else {
        size
    };
    let upper = offset.checked_add(size)?.min(bytes.len());
    let mut i = offset;
    while i + PATTERN_SIZE < upper {
        let word = u16::from_le_bytes(read_at::<2>(bytes, i)?);
        if word != WORD_JMP {
            i += 1;
            continue;
        }
        let disp = u32::from_le_bytes(read_at::<4>(bytes, i + 2)?);
        let slot = match architecture {
            Architecture::X64 => range
                .base
                .checked_add(i)?
                .checked_add(6)?
                .wrapping_add_signed(disp as i32 as isize),
            Architecture::X86 => disp as usize,
        };
        if !scan.covers_slot(slot, ptr_width) {
            i += 1;
            continue;
        }
        let Some(slot_value) = scan.read_slot(slot, ptr_width) else {
            i += 1;
            continue;
        };
        if slot_value == func_addr {
            return range.base.checked_add(i);
        }
        i += 1;
    }
    None
}

pub fn find_iat_call_or_mov(range: &ScanRange, slot: usize, mov: Option<u8>) -> Option<usize> {
    let slot_bytes = (slot as u32).to_le_bytes();
    let (bytes, mask): ([u8; 6], [u8; 6]) = match mov {
        None => (
            [
                0xff,
                0x15,
                slot_bytes[0],
                slot_bytes[1],
                slot_bytes[2],
                slot_bytes[3],
            ],
            [u8::MAX; 6],
        ),
        Some(reg) => (
            [
                0x8b,
                reg,
                slot_bytes[0],
                slot_bytes[1],
                slot_bytes[2],
                slot_bytes[3],
            ],
            [
                u8::MAX,
                if reg == 0x11 { 0 } else { u8::MAX },
                u8::MAX,
                u8::MAX,
                u8::MAX,
                u8::MAX,
            ],
        ),
    };
    let pattern = BytePattern::from_bytes_mask(&bytes, &mask).ok()?;
    let offset = pattern.find(&range.bytes)?;
    range.base.checked_add(offset)
}

pub fn find_iat_call_or_mov_all(range: &ScanRange, slot: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let slot_bytes = (slot as u32).to_le_bytes();

    let call_bytes = [
        0xff,
        0x15,
        slot_bytes[0],
        slot_bytes[1],
        slot_bytes[2],
        slot_bytes[3],
    ];
    if let Ok(call_pattern) = BytePattern::from_bytes_mask(&call_bytes, &[u8::MAX; 6]) {
        let mut cur = 0;
        while cur + 6 <= range.bytes.len() {
            if let Some(off) = call_pattern.find(&range.bytes[cur..]) {
                let match_off = cur + off;
                if let Some(addr) = range.base.checked_add(match_off) {
                    out.push(addr);
                }
                cur = match_off + 1;
            } else {
                break;
            }
        }
    }

    let mov_bytes = [
        0x8b,
        0x00,
        slot_bytes[0],
        slot_bytes[1],
        slot_bytes[2],
        slot_bytes[3],
    ];
    let mov_mask = [u8::MAX, 0, u8::MAX, u8::MAX, u8::MAX, u8::MAX];
    if let Ok(mov_pattern) = BytePattern::from_bytes_mask(&mov_bytes, &mov_mask) {
        let mut cur = 0;
        while cur + 6 <= range.bytes.len() {
            if let Some(off) = mov_pattern.find(&range.bytes[cur..]) {
                let match_off = cur + off;
                if let Some(addr) = range.base.checked_add(match_off)
                    && !out.contains(&addr)
                {
                    out.push(addr);
                }
                cur = match_off + 1;
            } else {
                break;
            }
        }
    }

    out.sort_unstable();
    out
}

pub fn main_module_base(ranges: &[ScanRange]) -> Option<usize> {
    ranges.iter().map(|range| range.base).min()
}

pub fn find_import_entry(ranges: &[ScanRange], module_base: usize, fun: usize) -> Option<usize> {
    let header = ranges.iter().find(|range| {
        range.base <= module_base
            && range
                .base
                .checked_add(range.bytes.len())
                .is_some_and(|end| module_base < end)
    })?;
    let header_offset = module_base.checked_sub(header.base)?;
    let (rva, size) = crate::discovery::parse_iat_directory(header.bytes.get(header_offset..)?)?;
    let first = module_base.checked_add(rva)?;
    let mut pos = 0usize;
    while pos.checked_add(4).is_some_and(|end| end <= size) {
        let slot = first.checked_add(pos)?;
        if ranges
            .iter()
            .find_map(|range| range_read_slot(range, slot, 4))
            == Some(fun)
        {
            return Some(slot);
        }
        pos += 4;
    }
    None
}

pub fn find_funcstart(range: &ScanRange, addr: usize, back_range: usize) -> Option<usize> {
    let pattern = BytePattern::from_bytes_mask(&[0x55, 0x8b, 0xec], &[u8::MAX; 3])
        .expect("funcstart pattern is 3 explicit bytes");
    reverse_find_in_range(&pattern, range, addr, back_range)
}

pub fn find_funcstart_aligned(range: &ScanRange, addr: usize, back_range: usize) -> Option<usize> {
    let start = addr & !0xf;

    let lower_bound = start
        .checked_sub(back_range)
        .unwrap_or(range.base)
        .max(range.base);
    let mut i = start;
    while i >= lower_bound && i >= range.base {
        let idx = i.checked_sub(range.base)?;
        if idx + 3 <= range.bytes.len() && range.bytes[idx..idx + 3] == [0x55, 0x8b, 0xec] {
            return Some(i);
        }
        if i < 0x10 {
            break;
        }
        i -= 0x10;
    }
    None
}

pub fn find_xref_reverse_check_call_op(range: &ScanRange, addr: usize, op: u8) -> Vec<usize> {
    let bytes = &range.bytes;
    let end_abs = range.base.checked_add(bytes.len()).unwrap_or(0);
    let mut now = end_abs;
    let mut result = Vec::new();
    while now > range.base {
        let call_addr = now.wrapping_sub(5);
        let Some(call_idx) = call_addr.checked_sub(range.base) else {
            now = now.wrapping_sub(1);
            continue;
        };

        let Some(rel_bytes) = read_at::<4>(bytes, call_idx + 1) else {
            now = now.wrapping_sub(1);
            continue;
        };
        let relative = i32::from_le_bytes(rel_bytes);

        if now.wrapping_add(relative as usize) == addr && bytes[call_idx] == op {
            result.push(call_addr);
        }
        now = now.wrapping_sub(1);
    }
    result
}

pub fn find_call_or_jmp_rel(
    range: &ScanRange,
    architecture: Architecture,
    fun: usize,
    jmp: bool,
) -> Option<usize> {
    let bytes = &range.bytes;
    let size = bytes.len().saturating_sub(PATTERN_SIZE);
    let sig = if jmp { 0xe9 } else { 0xe8 };
    let mut i = MEMORY_PADDING_OFFSET;
    while i < size {
        if bytes[i] != sig {
            i += 1;
            continue;
        }

        let Some(rel_bytes) = read_at::<4>(bytes, i + 1) else {
            i += 1;
            continue;
        };
        let rel = u32::from_le_bytes(rel_bytes);

        let mut target = range
            .base
            .wrapping_add(i)
            .wrapping_add(5)
            .wrapping_add(rel as usize);
        if architecture == Architecture::X86 {
            target &= 0xFFFF_FFFF;
        }
        if fun == target {
            return range.base.checked_add(i);
        }

        i += 6;
    }
    None
}

pub fn find_call_or_jmp_abs<'a>(
    scan: impl Into<CallerScan<'a>>,
    fun: usize,
    jmp: bool,
) -> Option<usize> {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let size = bytes.len().saturating_sub(PATTERN_SIZE);
    let sig = if jmp { WORD_JMP } else { WORD_CALL };
    let mut i = MEMORY_PADDING_OFFSET;
    while i < size {
        let Some(word) = read_at::<2>(bytes, i) else {
            i += 1;
            continue;
        };
        if u16::from_le_bytes(word) != sig {
            i += 1;
            continue;
        }

        let Some(disp_bytes) = read_at::<4>(bytes, i + 2) else {
            i += 1;
            continue;
        };
        let slot = u32::from_le_bytes(disp_bytes) as usize;

        if slot <= range.base || !scan.covers_slot(slot, PATTERN_SIZE) {
            i += 1;
            continue;
        }

        let Some(slot_value) = scan.read_slot(slot, 4) else {
            i += 1;
            continue;
        };
        if slot_value as u32 != fun as u32 {
            i += 6;
            continue;
        }
        return range.base.checked_add(i);
    }
    None
}

pub fn find_call_and_entry_rel(
    range: &ScanRange,
    architecture: Architecture,
    fun: usize,
    sig: u32,
) -> Option<usize> {
    let bytes = &range.bytes;
    let call_site = find_call_or_jmp_rel(range, architecture, fun, false)?;

    let stop = call_site.wrapping_sub(ENTRY_REVERSE_LENGTH);
    let mask = sig_mask(sig);
    let mut j = call_site;
    while j > stop {
        let Some(idx) = j.checked_sub(range.base) else {
            j = j.wrapping_sub(1);
            continue;
        };
        let Some(value) = read_at::<4>(bytes, idx) else {
            j = j.wrapping_sub(1);
            continue;
        };
        if (u32::from_le_bytes(value) & mask) == sig {
            return Some(j);
        }
        j = j.wrapping_sub(1);
    }
    None
}

const ENTRY_REVERSE_LENGTH: usize = 0x800;

pub fn find_word_call<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    op: u16,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let ptr_width = match architecture {
        Architecture::X64 => 8usize,
        Architecture::X86 => 4usize,
    };
    let size = if size == 0 {
        bytes.len().saturating_sub(offset)
    } else {
        size
    };
    let upper = offset.checked_add(size)?.min(bytes.len());
    let mut i = offset;
    while i + PATTERN_SIZE < upper {
        if u16::from_le_bytes(read_at::<2>(bytes, i)?) != op {
            i += 1;
            continue;
        }

        let disp = u32::from_le_bytes(read_at::<4>(bytes, i + 2)?);
        let slot = match architecture {
            Architecture::X64 => range
                .base
                .checked_add(i)?
                .checked_add(6)?
                .wrapping_add_signed(disp as i32 as isize),
            Architecture::X86 => disp as usize,
        };
        if !(slot > range.base && scan.covers_slot(slot, ptr_width)) {
            i += 1;
            continue;
        }

        let slot_value = scan.read_slot(slot, ptr_width)?;
        if slot_value == func_addr {
            return range.base.checked_add(i);
        }
        i += 1;
    }
    None
}

pub fn find_last_word_call<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    op: u16,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let ptr_width = match architecture {
        Architecture::X64 => 8usize,
        Architecture::X86 => 4usize,
    };
    let size = if size == 0 {
        bytes.len().saturating_sub(offset)
    } else {
        size
    };
    let upper = offset.checked_add(size)?.min(bytes.len());
    let mut ret = None;
    let mut i = offset;
    while i + PATTERN_SIZE < upper {
        if u16::from_le_bytes(read_at::<2>(bytes, i)?) != op {
            i += 1;
            continue;
        }
        let disp = u32::from_le_bytes(read_at::<4>(bytes, i + 2)?);
        let slot = match architecture {
            Architecture::X64 => range
                .base
                .checked_add(i)?
                .checked_add(6)?
                .wrapping_add_signed(disp as i32 as isize),
            Architecture::X86 => disp as usize,
        };
        if !(slot > range.base && scan.covers_slot(slot, ptr_width)) {
            i += 1;
            continue;
        }
        let Some(slot_value) = scan.read_slot(slot, ptr_width) else {
            i += 1;
            continue;
        };
        if slot_value == func_addr {
            ret = Some(i);
        }
        i += 1;
    }
    range.base.checked_add(ret?)
}

fn relative_call_target(
    base: usize,
    offset: usize,
    relative: u32,
    architecture: Architecture,
) -> u64 {
    match architecture {
        Architecture::X64 => (base as u64)
            .wrapping_add(offset as u64)
            .wrapping_add(5)
            .wrapping_add(relative as u64),
        Architecture::X86 => (base as u32)
            .wrapping_add(offset as u32)
            .wrapping_add(5)
            .wrapping_add(relative) as u64,
    }
}

pub fn find_byte_call(
    range: &ScanRange,
    architecture: Architecture,
    op: u8,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    let bytes = &range.bytes;
    let size = if size == 0 {
        bytes.len().saturating_sub(offset)
    } else {
        size
    };
    let upper = offset.checked_add(size)?.min(bytes.len());
    let mut i = offset;
    while i + PATTERN_SIZE < upper {
        if bytes.get(i).copied()? != op {
            i += 1;
            continue;
        }

        let rel = u32::from_le_bytes(read_at::<4>(bytes, i + 1)?);

        let target = relative_call_target(range.base, i, rel, architecture);
        let expected = match architecture {
            Architecture::X64 => func_addr as u64,
            Architecture::X86 => (func_addr as u32) as u64,
        };
        if target == expected {
            return range.base.checked_add(i);
        }
        i += 1;
    }
    None
}

pub fn find_last_byte_call(
    range: &ScanRange,
    architecture: Architecture,
    op: u8,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    let bytes = &range.bytes;
    let size = if size == 0 {
        bytes.len().saturating_sub(offset)
    } else {
        size
    };
    let upper = offset.checked_add(size)?.min(bytes.len());
    let mut ret = None;
    let mut i = offset;
    while i + PATTERN_SIZE < upper {
        if bytes.get(i).copied()? != op {
            i += 1;
            continue;
        }
        let Some(rel_bytes) = read_at::<4>(bytes, i + 1) else {
            i += 1;
            continue;
        };
        let rel = u32::from_le_bytes(rel_bytes);
        let target = relative_call_target(range.base, i, rel, architecture);
        let expected = match architecture {
            Architecture::X64 => func_addr as u64,
            Architecture::X86 => (func_addr as u32) as u64,
        };
        if target == expected {
            ret = Some(i);
        }
        i += 1;
    }
    range.base.checked_add(ret?)
}

const BYTE_JMP: u8 = 0xe9;

const BYTE_CALL: u8 = 0xe8;

pub fn find_short_jump_address(
    range: &ScanRange,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    find_byte_call(range, architecture, BYTE_JMP, func_addr, offset, size)
}

pub fn find_last_short_jump_address(
    range: &ScanRange,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    find_last_byte_call(range, architecture, BYTE_JMP, func_addr, offset, size)
}

pub fn find_near_call_address(
    range: &ScanRange,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    find_byte_call(range, architecture, BYTE_CALL, func_addr, offset, size)
}

pub fn find_last_long_jump_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    find_last_word_call(scan, architecture, WORD_JMP, func_addr, offset, size)
}

pub fn find_last_far_call_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    find_last_word_call(scan, architecture, WORD_CALL, func_addr, offset, size)
}

pub fn find_last_near_call_address(
    range: &ScanRange,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
) -> Option<usize> {
    find_last_byte_call(range, architecture, BYTE_CALL, func_addr, offset, size)
}

pub fn find_push_byte_address(
    range: &ScanRange,
    value: u8,
    from: usize,
    to: usize,
) -> Option<usize> {
    let pattern =
        BytePattern::from_bytes_mask(&[0x6a, value], &[u8::MAX; 2]).expect("push imm8 pattern");
    let start_idx = from.saturating_sub(range.base).min(range.bytes.len());
    let stop_idx = to.saturating_sub(range.base).min(range.bytes.len());
    let offset = pattern.find(&range.bytes[start_idx..stop_idx])?;
    range.base.checked_add(start_idx + offset)
}

pub fn iter_word_call<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    op: u16,
    func_addr: usize,
    offset: usize,
    size: usize,
    mut callback: impl FnMut(usize) -> bool,
) -> bool {
    let scan = scan.into();
    let range = scan.range;
    let bytes = &range.bytes;
    let ptr_width = match architecture {
        Architecture::X64 => 8usize,
        Architecture::X86 => 4usize,
    };
    let Some(total) = offset.checked_add(if size == 0 { bytes.len() } else { size }) else {
        return true;
    };
    let upper = total.min(bytes.len());
    let mut i = offset;
    while i + PATTERN_SIZE < upper {
        let Some(word) = read_at::<2>(bytes, i) else {
            return true;
        };
        if u16::from_le_bytes(word) != op {
            i += 1;
            continue;
        }
        let Some(disp_arr) = read_at::<4>(bytes, i + 2) else {
            return true;
        };
        let disp = u32::from_le_bytes(disp_arr);
        let slot = match architecture {
            Architecture::X64 => match range
                .base
                .checked_add(i)
                .and_then(|site| site.checked_add(6))
                .map(|site| site.wrapping_add_signed(disp as i32 as isize))
            {
                Some(slot) => slot,
                None => return true,
            },
            Architecture::X86 => disp as usize,
        };
        if !(slot > range.base && scan.covers_slot(slot, ptr_width)) {
            i += 1;
            continue;
        }
        let Some(slot_value) = scan.read_slot(slot, ptr_width) else {
            i += 1;
            continue;
        };
        if slot_value == func_addr {
            let Some(site) = range.base.checked_add(i) else {
                return true;
            };
            if !callback(site) {
                return false;
            }
        }
        i += 1;
    }
    true
}

pub fn iter_byte_call(
    range: &ScanRange,
    architecture: Architecture,
    op: u8,
    func_addr: usize,
    offset: usize,
    size: usize,
    mut callback: impl FnMut(usize) -> bool,
) -> bool {
    let bytes = &range.bytes;
    let Some(total) = offset.checked_add(if size == 0 { bytes.len() } else { size }) else {
        return true;
    };
    let upper = total.min(bytes.len());
    let mut i = offset;
    while i + PATTERN_SIZE < upper {
        if bytes.get(i).copied() != Some(op) {
            i += 1;
            continue;
        }
        let Some(rel_arr) = read_at::<4>(bytes, i + 1) else {
            return true;
        };
        let rel = u32::from_le_bytes(rel_arr);
        let mut target = range
            .base
            .wrapping_add(i)
            .wrapping_add(5)
            .wrapping_add(rel as usize);
        if architecture == Architecture::X86 {
            target &= 0xFFFF_FFFF;
        }
        if target == func_addr {
            let Some(site) = range.base.checked_add(i) else {
                return true;
            };
            if !callback(site) {
                return false;
            }
        }
        i += 1;
    }
    true
}

pub fn iter_long_jump_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
    callback: impl FnMut(usize) -> bool,
) -> bool {
    iter_word_call(
        scan,
        architecture,
        WORD_JMP,
        func_addr,
        offset,
        size,
        callback,
    )
}

pub fn iter_short_jump_address(
    range: &ScanRange,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
    callback: impl FnMut(usize) -> bool,
) -> bool {
    iter_byte_call(
        range,
        architecture,
        BYTE_JMP,
        func_addr,
        offset,
        size,
        callback,
    )
}

pub fn iter_far_call_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
    callback: impl FnMut(usize) -> bool,
) -> bool {
    iter_word_call(
        scan,
        architecture,
        WORD_CALL,
        func_addr,
        offset,
        size,
        callback,
    )
}

pub fn iter_near_call_address(
    range: &ScanRange,
    architecture: Architecture,
    func_addr: usize,
    offset: usize,
    size: usize,
    callback: impl FnMut(usize) -> bool,
) -> bool {
    iter_byte_call(
        range,
        architecture,
        BYTE_CALL,
        func_addr,
        offset,
        size,
        callback,
    )
}

pub fn iter_unique_caller_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    sig: u32,
    caller_search_size: usize,
    offset: usize,
    mut callback: impl FnMut(usize) -> bool,
) -> bool {
    let mut prev_addr = 0usize;
    iter_caller_address(
        scan,
        architecture,
        func_addr,
        sig,
        caller_search_size,
        offset,
        |addr, _call| {
            if prev_addr == addr {
                return true;
            }
            prev_addr = addr;
            callback(addr)
        },
    )
}

pub fn iter_unique_caller_address_after_int3<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    caller_search_size: usize,
    offset: usize,
    mut callback: impl FnMut(usize) -> bool,
) -> bool {
    let scan = scan.into();
    let mut prev_addr = 0usize;
    iter_caller_address(
        scan,
        architecture,
        func_addr,
        WORD_2INT3,
        caller_search_size,
        offset,
        |addr, _call| {
            if prev_addr == addr {
                return true;
            }
            prev_addr = addr;
            match skip_int3_padding(scan.range, addr) {
                Some(start) => callback(start),

                None => true,
            }
        },
    )
}

pub fn iter_aligned_near_caller_address(
    range: &ScanRange,
    architecture: Architecture,
    func_addr: usize,
    caller_search_size: usize,
    offset: usize,
    mut callback: impl FnMut(usize) -> bool,
) -> bool {
    let mut prev_addr = 0usize;
    iter_near_call_address(range, architecture, func_addr, offset, 0, |site| {
        match find_enclosing_aligned_function(range, site, caller_search_size) {
            Some(func_start) if func_start != prev_addr => {
                prev_addr = func_start;
                callback(func_start)
            }
            _ => true,
        }
    })
}

pub fn find_aligned_near_caller_address(
    range: &ScanRange,
    architecture: Architecture,
    func_addr: usize,
    caller_search_size: usize,
    offset: usize,
) -> Option<usize> {
    let site = find_near_call_address(range, architecture, func_addr, offset, 0)?;
    find_enclosing_aligned_function(range, site, caller_search_size)
}

pub fn find_last_aligned_near_caller_address<'a>(
    scan: impl Into<CallerScan<'a>>,
    architecture: Architecture,
    func_addr: usize,
    caller_search_size: usize,
    offset: usize,
) -> Option<usize> {
    let scan = scan.into();
    let entry = find_last_caller_address_after_int3(
        scan,
        architecture,
        func_addr,
        caller_search_size,
        offset,
    )?;
    find_enclosing_aligned_function(scan.range, entry, caller_search_size)
}

pub fn find_enclosing_function_after_dword(
    range: &ScanRange,
    sig: u32,
    start: usize,
    back_range: usize,
    step: usize,
) -> Option<usize> {
    if step == 0 {
        return None;
    }
    let start = start & !0xf;
    let start_idx = start.checked_sub(range.base)?;
    if start_idx > range.bytes.len() {
        return None;
    }
    let boundary = start.wrapping_sub(back_range);
    let mut i = start;
    while i > boundary {
        let idx = i.checked_sub(range.base)?;
        let window: [u8; 4] = range.bytes.get(idx - 4..idx)?.try_into().ok()?;
        if u32::from_le_bytes(window) == sig {
            return Some(i);
        }
        i = i.checked_sub(step)?;
    }
    None
}

pub fn find_enclosing_function_before_dword(
    range: &ScanRange,
    sig: u32,
    start: usize,
    back_range: usize,
    step: usize,
) -> Option<usize> {
    find_enclosing_function_after_dword(range, sig, start, back_range, step)
        .and_then(|addr| addr.checked_sub(4))
}

pub fn find_enclosing_function_after_int3(
    range: &ScanRange,
    start: usize,
    back_range: usize,
    step: usize,
) -> Option<usize> {
    find_enclosing_function_after_dword(range, 0xcccc_cccc, start, back_range, step)
}

pub fn find_enclosing_function_after_nop(
    range: &ScanRange,
    start: usize,
    back_range: usize,
    step: usize,
) -> Option<usize> {
    find_enclosing_function_after_dword(range, 0x9090_9090, start, back_range, step)
}

pub fn find_bytes_all(
    range: &ScanRange,
    pattern: &BytePattern,
    lower_bound: usize,
    upper_bound: usize,
) -> Vec<usize> {
    let mut out = Vec::new();
    if pattern.is_empty() {
        return out;
    }
    let mut cur = lower_bound
        .saturating_sub(range.base)
        .min(range.bytes.len());
    let stop = upper_bound
        .saturating_sub(range.base)
        .min(range.bytes.len());
    while cur + pattern.len() <= stop {
        let Some(offset) = pattern.find(&range.bytes[cur..stop]) else {
            break;
        };
        let match_idx = cur + offset;
        match range.base.checked_add(match_idx) {
            Some(addr) => out.push(addr),
            None => break,
        }

        cur = match_idx + pattern.len();
    }
    out
}

use crate::discovery::read_window as read_at;

fn read_uptr(bytes: &[u8], offset: usize, ptr_width: usize) -> Option<usize> {
    match ptr_width {
        8 => {
            let arr: [u8; 8] = read_at(bytes, offset)?;
            Some(u64::from_le_bytes(arr) as usize)
        }
        4 => {
            let arr: [u8; 4] = read_at(bytes, offset)?;
            Some(u32::from_le_bytes(arr) as usize)
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/scan.rs"]
mod tests;
