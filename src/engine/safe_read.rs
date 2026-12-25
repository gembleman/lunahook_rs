use crate::discovery::readable_span_from;

pub(crate) fn bytes(address: usize, length: usize) -> Option<Vec<u8>> {
    if address == 0 || length == 0 {
        return Some(Vec::new());
    }
    use windows_sys::Win32::System::{
        Diagnostics::Debug::ReadProcessMemory, Threading::GetCurrentProcess,
    };

    address.checked_add(length)?;
    let mut output = vec![0u8; length];
    let mut bytes_read = 0;
    let success = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            address as *const _,
            output.as_mut_ptr().cast(),
            length,
            &raw mut bytes_read,
        )
    };
    (success != 0 && bytes_read == length).then_some(output)
}

pub(crate) fn u8(address: usize) -> Option<u8> {
    Some(*bytes(address, 1)?.first()?)
}

pub(crate) fn u16(address: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes(address, 2)?.try_into().ok()?))
}

pub(crate) fn u32(address: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes(address, 4)?.try_into().ok()?))
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn u64(address: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes(address, 8)?.try_into().ok()?))
}

pub(crate) fn usize(address: usize) -> Option<usize> {
    #[cfg(target_pointer_width = "64")]
    {
        Some(usize::from_le_bytes(bytes(address, 8)?.try_into().ok()?))
    }
    #[cfg(target_pointer_width = "32")]
    {
        Some(u32(address)? as usize)
    }
}

const PAGE_SIZE: usize = 4096;

pub(crate) fn bytes_to_page_end(cursor: usize) -> usize {
    PAGE_SIZE - (cursor % PAGE_SIZE)
}

pub(crate) fn c_string(address: usize, max: usize) -> Vec<u8> {
    if address == 0 || max == 0 {
        return Vec::new();
    }
    let mut output = Vec::new();
    let mut cursor = address;
    while output.len() < max {
        let span = match readable_span_from(cursor) {
            Some(span) => span,
            None => break,
        };
        let take = (max - output.len())
            .min(span.len())
            .min(bytes_to_page_end(cursor));
        if take == 0 {
            break;
        }
        let chunk = match bytes(cursor, take) {
            Some(chunk) => chunk,
            None => break,
        };
        let end = chunk
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(chunk.len());
        output.extend_from_slice(&chunk[..end]);
        if end != chunk.len() {
            break;
        }
        cursor = match cursor.checked_add(chunk.len()) {
            Some(cursor) => cursor,
            None => break,
        };
    }
    output
}

pub(crate) fn find_byte(address: usize, needle: u8, max: usize) -> Option<usize> {
    if address == 0 {
        return None;
    }
    let mut scanned = 0usize;
    while scanned < max {
        let cursor = address.checked_add(scanned)?;
        let take = (max - scanned).min(bytes_to_page_end(cursor));
        let chunk = bytes(cursor, take)?;
        if let Some(position) = memchr::memchr(needle, &chunk) {
            return Some(scanned + position);
        }
        scanned += take;
    }
    None
}

pub(crate) fn wide_raw(address: usize, max_units: usize) -> Vec<u16> {
    if address == 0 || max_units == 0 {
        return Vec::new();
    }
    let mut output = Vec::with_capacity(max_units.min(4096));
    let mut cursor = address;
    while output.len() < max_units {
        let Some(span) = readable_span_from(cursor) else {
            break;
        };
        let page_units = bytes_to_page_end(cursor) / 2;
        let span_units = (span.len() / 2).min(page_units);
        if span_units == 0 {
            break;
        }
        let take_units = (max_units - output.len()).min(span_units);
        let Some(chunk) = bytes(cursor, take_units * 2) else {
            break;
        };
        for pair in chunk.as_chunks::<2>().0 {
            output.push(u16::from_le_bytes(*pair));
        }
        let Some(next_cursor) = cursor.checked_add(take_units * 2) else {
            break;
        };
        cursor = next_cursor;
    }
    output
}

pub(crate) fn wide_string(address: usize, max_units: usize) -> Vec<u16> {
    if address == 0 || max_units == 0 {
        return Vec::new();
    }
    let mut output = Vec::new();
    for index in 0..max_units {
        let Some(offset) = index.checked_mul(2) else {
            break;
        };
        let Some(unit_address) = address.checked_add(offset) else {
            break;
        };
        let Some(unit) = u16(unit_address) else {
            break;
        };
        if unit == 0 {
            break;
        }
        output.push(unit);
    }
    output
}

#[cfg(test)]
#[path = "../../tests/unit/engine/safe_read.rs"]
mod tests;
