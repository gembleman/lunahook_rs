use super::*;
use crate::engine::config::EmbedOp;

fn size_capacity_bytes(value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&value.to_ne_bytes());
    out.extend_from_slice(&value.to_ne_bytes());
    out
}

#[test]
fn rejects_zero_address_or_misaligned_units() {
    assert!(text_union_set_text_ops(0, b"abc", 1).is_none());
    assert!(text_union_set_text_ops(0x1000, &[0u8; 3], 2).is_none());
    assert!(text_union_set_text_ops(0x1000, b"abc", 0).is_none());
}

#[test]
fn ansi_short_text_is_written_in_place() {
    let ops = text_union_set_text_ops(0x1000, b"abc", 1).expect("ops");
    assert_eq!(
        ops,
        vec![
            EmbedOp::InPlace {
                address: 0x1000,
                bytes: b"abc\0".to_vec(),
            },
            EmbedOp::InPlace {
                address: 0x1000 + TEXT_UNION_SIZE_OFFSET,
                bytes: size_capacity_bytes(3),
            },
        ]
    );
}

#[test]
fn ansi_long_text_swaps_the_pointer_field() {
    let text = b"01234567890123456789";
    let ops = text_union_set_text_ops(0x2000, text, 1).expect("ops");
    let mut expected_buffer = text.to_vec();
    expected_buffer.push(0);
    assert_eq!(
        ops,
        vec![
            EmbedOp::PointerToMemory {
                slot_address: 0x2000,
                buffer: expected_buffer,
            },
            EmbedOp::InPlace {
                address: 0x2000 + TEXT_UNION_SIZE_OFFSET,
                bytes: size_capacity_bytes(20),
            },
        ]
    );
}

#[test]
fn utf16_short_text_is_written_in_place() {
    let units: Vec<u16> = (0..7).map(|n| 0x30 + n).collect();
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    let ops = text_union_set_text_ops(0x3000, &bytes, 2).expect("ops");
    let mut expected_inline = bytes.clone();
    expected_inline.extend_from_slice(&[0, 0]);
    assert_eq!(
        ops,
        vec![
            EmbedOp::InPlace {
                address: 0x3000,
                bytes: expected_inline,
            },
            EmbedOp::InPlace {
                address: 0x3000 + TEXT_UNION_SIZE_OFFSET,
                bytes: size_capacity_bytes(7),
            },
        ]
    );
}

#[test]
fn utf16_long_text_swaps_the_pointer_field() {
    let units: Vec<u16> = (0..9).map(|n| 0x40 + n).collect();
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    let ops = text_union_set_text_ops(0x4000, &bytes, 2).expect("ops");
    let mut expected_buffer = bytes.clone();
    expected_buffer.extend_from_slice(&[0, 0]);
    assert_eq!(
        ops,
        vec![
            EmbedOp::PointerToMemory {
                slot_address: 0x4000,
                buffer: expected_buffer,
            },
            EmbedOp::InPlace {
                address: 0x4000 + TEXT_UNION_SIZE_OFFSET,
                bytes: size_capacity_bytes(9),
            },
        ]
    );
}

#[test]
fn utf16_boundary_at_short_capacity_goes_to_heap() {
    let units: Vec<u16> = (0..8).map(|n| 0x50 + n).collect();
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    let ops = text_union_set_text_ops(0x5000, &bytes, 2).expect("ops");
    assert!(matches!(ops[0], EmbedOp::PointerToMemory { .. }));
}
