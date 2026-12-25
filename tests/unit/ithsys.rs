use super::*;

#[test]
fn match_pattern_treats_wildcard_and_comparisons() {
    assert!(match_pattern(b"\x48\x89\x5c", b"\x48\x89\x5c"));

    assert!(match_pattern(b"\x48\xff\x5c", b"\x48\x11\x5c"));
    assert!(match_pattern(b"\x48\x00\x5c", b"\x48\x11\x5c"));
    assert!(match_pattern(b"\x48\x89\x5c", b"\x48\x89\x5c"));

    assert!(!match_pattern(b"\x48\x90\x5c", b"\x48\x89\x5c"));

    assert!(match_pattern(b"", b""));
    assert!(match_pattern(b"\x01", b""));
    assert!(!match_pattern(b"\x01", b"\x01\x02"));
}

#[test]
fn search_pattern_finds_the_first_offset_and_obeys_the_tail_quirk() {
    let data = b"\xaa\x48\x89\x5c\xbb\x48\x89\x5c";

    assert_eq!(search_pattern(data, b"\x48\x89\x5c"), 1);

    assert_eq!(search_pattern(b"\x00\x48\x89\x5c", b"\x48\x89\x5c"), 0);

    assert_eq!(search_pattern(b"\xaa\x48\xff\x5c\xbb", b"\x48\x11\x5c"), 1);

    assert_eq!(search_pattern(b"\x01\x02\x03", b"\x99"), 0);

    assert_eq!(search_pattern(b"\x01", b""), 0);
    assert_eq!(search_pattern(b"\x01", b"\x01\x02"), 0);

    assert_eq!(search_pattern(b"\x48\x89\x5c", b"\x48\x89\x5c"), 0);
}

#[test]
fn lead_byte_table_matches_the_source_regions() {
    assert_eq!(lead_byte_table(0x00), 1);
    assert_eq!(lead_byte_table(0x41), 1);
    assert_eq!(lead_byte_table(0x7f), 1);

    assert_eq!(lead_byte_table(0x80), 1);
    assert_eq!(lead_byte_table(0x81), 2);
    assert_eq!(lead_byte_table(0x9f), 2);

    assert_eq!(lead_byte_table(0xa0), 2);
    assert_eq!(lead_byte_table(0xa1), 1);
    assert_eq!(lead_byte_table(0xdf), 1);

    assert_eq!(lead_byte_table(0xe0), 2);
    assert_eq!(lead_byte_table(0xfc), 2);
    assert_eq!(lead_byte_table(0xfd), 1);
    assert_eq!(lead_byte_table(0xff), 1);

    for i in 0..0x100u16 {
        let v = LEAD_BYTE_TABLE[i as usize];
        assert!(v == 1 || v == 2, "byte {i:#04x} -> {v}");
    }

    let is_lead = |b: u8| lead_byte_table(b) == 2;
    for b in 0u16..0x100 {
        let b = b as u8;
        let expect = (0x81..=0x9f).contains(&b) || b == 0xa0 || (0xe0..=0xfc).contains(&b);
        assert_eq!(is_lead(b), expect, "byte {b:#04x}");
    }
}

#[test]
fn is_shiftjis_lead_byte_is_the_strict_predicate() {
    assert!(is_shiftjis_lead_byte(0x81));
    assert!(is_shiftjis_lead_byte(0x9f));
    assert!(is_shiftjis_lead_byte(0xe0));
    assert!(is_shiftjis_lead_byte(0xfc));

    assert!(!is_shiftjis_lead_byte(0x7f));
    assert!(!is_shiftjis_lead_byte(0x80));
    assert!(!is_shiftjis_lead_byte(0xa0));
    assert!(!is_shiftjis_lead_byte(0xfd));
    assert!(!is_shiftjis_lead_byte(0xff));

    for b in 0u16..0x100 {
        let b = b as u8;
        let expect = (0x81..=0x9f).contains(&b) || (0xe0..=0xfc).contains(&b);
        assert_eq!(is_shiftjis_lead_byte(b), expect, "byte {b:#04x}");
    }
}
