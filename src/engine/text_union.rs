use super::config::EmbedOp;

const TEXT_UNION_INLINE_BYTES: usize = 0x10;

const TEXT_UNION_SIZE_OFFSET: usize = 0x10;

pub(crate) fn text_union_set_text_ops(
    object_address: usize,
    text_units: &[u8],
    unit_size: usize,
) -> Option<Vec<EmbedOp>> {
    if object_address == 0 || unit_size == 0 || !text_units.len().is_multiple_of(unit_size) {
        return None;
    }
    let element_count = text_units.len() / unit_size;
    let short_capacity = TEXT_UNION_INLINE_BYTES / unit_size;

    let mut terminated = Vec::with_capacity(text_units.len() + unit_size);
    terminated.extend_from_slice(text_units);
    terminated.extend(std::iter::repeat_n(0u8, unit_size));

    let mut ops = Vec::with_capacity(2);
    if element_count < short_capacity {
        ops.push(EmbedOp::InPlace {
            address: object_address,
            bytes: terminated,
        });
    } else {
        ops.push(EmbedOp::PointerToMemory {
            slot_address: object_address,
            buffer: terminated,
        });
    }

    let ptr_size = std::mem::size_of::<usize>();
    let mut size_capacity = Vec::with_capacity(ptr_size * 2);
    size_capacity.extend_from_slice(&element_count.to_ne_bytes());
    size_capacity.extend_from_slice(&element_count.to_ne_bytes());
    ops.push(EmbedOp::InPlace {
        address: object_address.checked_add(TEXT_UNION_SIZE_OFFSET)?,
        bytes: size_capacity,
    });

    Some(ops)
}

pub(crate) fn text_union_object_size() -> usize {
    TEXT_UNION_INLINE_BYTES + 2 * std::mem::size_of::<usize>()
}

pub(crate) fn text_union_read_w(object_address: usize) -> Option<Vec<u16>> {
    if object_address == 0 {
        return None;
    }
    let ptr_size = std::mem::size_of::<usize>();
    let size = crate::engine::safe_read::u32(object_address.checked_add(TEXT_UNION_SIZE_OFFSET)?)?;
    let capacity = crate::engine::safe_read::u32(
        object_address
            .checked_add(TEXT_UNION_SIZE_OFFSET)?
            .checked_add(ptr_size)?,
    )?;
    if size == 0 || size > capacity {
        return None;
    }
    let short_capacity = (TEXT_UNION_INLINE_BYTES / 2) as u32;
    let text_addr = if capacity < short_capacity {
        object_address
    } else {
        crate::engine::safe_read::usize(object_address)?
    };
    Some(crate::engine::safe_read::wide_string(
        text_addr,
        size as usize,
    ))
}

#[cfg(test)]
#[path = "../../tests/unit/engine/text_union.rs"]
mod tests;
