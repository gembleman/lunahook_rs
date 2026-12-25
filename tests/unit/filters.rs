use super::*;
use rstest::rstest;

#[rstest]
#[case::replaces_every_occurrence(b"a\nb\nc" as &[u8], b"a b c" as &[u8])]
#[case::no_match_is_noop(b"abc", b"abc")]
fn char_replacer_bytes_cases(#[case] input: &[u8], #[case] expected: &[u8]) {
    let mut buf = FilterBuffer::from_bytes(input);
    char_replacer_bytes(&mut buf, b'\n', b' ');
    assert_eq!(buf.as_bytes(), expected);
}

#[test]
fn char_replacer_utf16_odd_length_preserves_trailing_byte() {
    let mut buf = FilterBuffer {
        data: vec![0x41, 0x00, 0x0A, 0x00, 0x42, 0x00, 0xFF],
        ..FilterBuffer::default()
    };
    char_replacer_utf16(&mut buf, u16::from(b'\n'), u16::from(b' '));
    assert_eq!(buf.as_bytes(), &[0x41, 0x00, 0x20, 0x00, 0x42, 0x00, 0xFF]);
    assert_eq!(buf.len(), 7, "CharReplacer never touches the buffer length");
}

#[rstest]
#[case::removes_all_occurrences(b"a\nb\nc\n" as &[u8], b"abc" as &[u8])]
#[case::no_match(b"abc", b"abc")]
#[case::match_at_start_and_end(b"\nab\n", b"ab")]
#[case::shrinks_to_empty(b"\n\n\n", b"")]
#[case::uses_memchr_and_ignores_embedded_nul(&[b'a', 0x00, b'\n', b'b'], &[b'a', 0x00, b'b'])]
fn char_filter_bytes_cases(#[case] input: &[u8], #[case] expected: &[u8]) {
    let mut buf = FilterBuffer::from_bytes(input);
    char_filter_bytes(&mut buf, b'\n');
    assert_eq!(buf.as_bytes(), expected);
}

#[test]
fn char_filter_utf16_stops_scanning_at_embedded_zero_unit() {
    let units: [u16; 4] = [0x0061, 0x0000, 0x000A, 0x0062];
    let mut buf = FilterBuffer::from_utf16(&units);
    char_filter_utf16(&mut buf, u16::from(b'\n'));
    assert_eq!(
        buf.as_utf16(),
        &units[..],
        "scan stops at the embedded zero unit"
    );
}

#[test]
fn char_filter_utf16_odd_length_drops_trailing_byte() {
    let mut buf = FilterBuffer {
        data: vec![0x61, 0x00, 0x0A, 0x00, 0x62, 0x00, 0xFF],
        ..FilterBuffer::default()
    };
    char_filter_utf16(&mut buf, u16::from(b'\n'));
    assert_eq!(buf.as_utf16(), &[0x0061, 0x0062][..]);
    assert_eq!(
        buf.len(),
        4,
        "trailing odd byte is dropped, unlike CharReplacer"
    );
}

#[rstest]
#[case::removes_any_of_the_set(b"hello world" as &[u8], b"aeiou" as &[u8], b"hll wrld" as &[u8])]
#[case::stops_at_embedded_nul(&[b'a', 0x00, b'x', b'b'], b"xb", &[b'a', 0x00, b'x', b'b'])]
fn chars_filter_bytes_cases(#[case] input: &[u8], #[case] set: &[u8], #[case] expected: &[u8]) {
    let mut buf = FilterBuffer::from_bytes(input);
    chars_filter_bytes(&mut buf, set);
    assert_eq!(buf.as_bytes(), expected);
}

#[test]
fn chars_filter_utf16_removes_any_of_the_set() {
    let units: [u16; 5] = [0x61, 0x65, 0x62, 0x69, 0x63];
    let mut buf = FilterBuffer::from_utf16(&units);
    chars_filter_utf16(&mut buf, &[0x61, 0x65, 0x69]);
    assert_eq!(buf.as_utf16(), &[0x62, 0x63][..]);
}

#[rstest]
#[case::removes_multiple_matches(b"xabyabz" as &[u8], b"ab" as &[u8], b"xyz" as &[u8])]
#[case::no_match(b"xyz", b"ab", b"xyz")]
#[case::match_at_start_and_end(b"ab-ab", b"ab", b"-")]
#[case::overlapping_candidates(b"ababa", b"aba", b"ba")]
#[case::shrinks_to_empty_on_full_overlap(b"aaaa", b"aa", b"")]
fn string_filter_bytes_cases(
    #[case] input: &[u8],
    #[case] pattern: &[u8],
    #[case] expected: &[u8],
) {
    let mut buf = FilterBuffer::from_bytes(input);
    string_filter_bytes(&mut buf, pattern);
    assert_eq!(buf.as_bytes(), expected);
}

#[test]
fn string_filter_utf16_removes_multiple_matches() {
    let units: Vec<u16> = "xabyabz".encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&units);
    let pat: Vec<u16> = "ab".encode_utf16().collect();
    string_filter_utf16(&mut buf, &pat);
    assert_eq!(buf.as_utf16(), "xyz".encode_utf16().collect::<Vec<_>>());
}

#[test]
fn string_filter_utf16_odd_length_drops_trailing_byte() {
    let mut buf = FilterBuffer {
        data: vec![0x61, 0x00, 0x62, 0x00, 0xFF],
        ..FilterBuffer::default()
    };
    string_filter_utf16(&mut buf, &[0x61]);
    assert_eq!(buf.as_utf16(), &[0x62][..]);
    assert_eq!(buf.len(), 2);
}

#[rstest]
#[case::no_match(b"plain text" as &[u8], b"plain text" as &[u8])]
#[case::single_pair(b"a[b]c", b"ac")]
#[case::multiple_pairs_shrink_to_empty(b"[x][y]", b"")]
#[case::missing_closer_stops_entirely(b"[abc", b"[abc")]
#[case::first_closer_wins_ignoring_inner_and_outer_pair(b"[abc [y] tail", b" tail")]
#[case::no_nesting_balance(b"[a[b]c]", b"c]")]
fn string_filter_between_bytes_cases(#[case] input: &[u8], #[case] expected: &[u8]) {
    let mut buf = FilterBuffer::from_bytes(input);
    string_filter_between_bytes(&mut buf, b"[", b"]");
    assert_eq!(buf.as_bytes(), expected);
}

#[test]
fn string_filter_between_utf16_single_pair() {
    let text: Vec<u16> = "a<b>c".encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&text);
    let fr: Vec<u16> = "<".encode_utf16().collect();
    let to: Vec<u16> = ">".encode_utf16().collect();
    string_filter_between_utf16(&mut buf, &fr, &to);
    assert_eq!(buf.as_utf16(), "ac".encode_utf16().collect::<Vec<_>>());
}

#[rstest]
#[case::multiple_matches(b"ababab" as &[u8], b"XXX" as &[u8])]
#[case::no_match(b"xyz", b"xyz")]
#[case::match_at_end(b"xab", b"xX")]
fn string_char_replacer_bytes_cases(#[case] input: &[u8], #[case] expected: &[u8]) {
    let mut buf = FilterBuffer::from_bytes(input);
    string_char_replacer_bytes(&mut buf, b"ab", b'X');
    assert_eq!(buf.as_bytes(), expected);
}

#[test]
fn string_char_replacer_utf16_multiple_matches() {
    let text: Vec<u16> = "ababab".encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&text);
    let pat: Vec<u16> = "ab".encode_utf16().collect();
    string_char_replacer_utf16(&mut buf, &pat, u16::from(b'X'));
    assert_eq!(buf.as_utf16(), "XXX".encode_utf16().collect::<Vec<_>>());
}

#[rstest]
#[case::shrinking_replacement(b"hello world" as &[u8], b"hello" as &[u8], b"hi" as &[u8], b"hi world" as &[u8])]
#[case::growing_replacement(b"hi world", b"hi", b"hello", b"hello world")]
#[case::growing_multiple_matches(b"aaa", b"a", b"bb", b"bbbbbb")]
#[case::no_match(b"xyz", b"ab", b"Q", b"xyz")]
#[case::same_length_in_place(b"cat cat cat", b"cat", b"dog", b"dog dog dog")]
fn string_replacer_bytes_cases(
    #[case] input: &[u8],
    #[case] src: &[u8],
    #[case] dst: &[u8],
    #[case] expected: &[u8],
) {
    let mut buf = FilterBuffer::from_bytes(input);
    string_replacer_bytes(&mut buf, src, dst);
    assert_eq!(buf.as_bytes(), expected);
}

#[test]
fn string_replacer_utf16_growing_replacement() {
    let text: Vec<u16> = "hi world".encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&text);
    let src: Vec<u16> = "hi".encode_utf16().collect();
    let dst: Vec<u16> = "hello".encode_utf16().collect();
    string_replacer_utf16(&mut buf, &src, &dst);
    assert_eq!(
        buf.as_utf16(),
        "hello world".encode_utf16().collect::<Vec<_>>()
    );
}

#[test]
fn new_line_char_filter_a_removes_newlines() {
    let mut buf = FilterBuffer::from_bytes(b"a\nb");
    new_line_char_filter_a(&mut buf);
    assert_eq!(buf.as_bytes(), b"ab");
}

#[test]
fn new_line_char_to_space_a_replaces_newlines() {
    let mut buf = FilterBuffer::from_bytes(b"a\nb");
    new_line_char_to_space_a(&mut buf);
    assert_eq!(buf.as_bytes(), b"a b");
}

#[test]
fn new_line_char_filter_w_removes_newlines() {
    let text: Vec<u16> = "a\nb".encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&text);
    new_line_char_filter_w(&mut buf);
    assert_eq!(buf.as_utf16(), "ab".encode_utf16().collect::<Vec<_>>());
}

#[rstest]
#[case::clears_pure_ascii(b"hello" as &[u8], b"" as &[u8])]
#[case::leaves_non_ascii_untouched(&[b'h', b'i', 0x81, 0xA4], &[b'h', b'i', 0x81, 0xA4])]
fn all_ascii_filter_bytes_cases(#[case] input: &[u8], #[case] expected: &[u8]) {
    let mut buf = FilterBuffer::from_bytes(input);
    all_ascii_filter_bytes(&mut buf);
    assert_eq!(buf.as_bytes(), expected);
}

#[rstest]
#[case::clears_pure_ascii("hello", "")]
#[case::leaves_non_ascii_untouched("こんにちは", "こんにちは")]
fn all_ascii_filter_utf16_cases(#[case] input: &str, #[case] expected: &str) {
    let text: Vec<u16> = input.encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&text);
    all_ascii_filter_utf16(&mut buf);
    assert_eq!(
        buf.as_utf16(),
        expected.encode_utf16().collect::<Vec<u16>>()
    );
}

#[rstest]
#[case::accepts_valid_multibyte_text("こんにちは".as_bytes(), true)]
#[case::rejects_invalid_leading_byte(&[0xFF, 0xFE], false)]
#[case::rejects_truncated_trailing_sequence(&[0xE3, 0x81], false)]
#[case::accepts_empty_buffer(&[], true)]
fn is_utf8_cases(#[case] input: &[u8], #[case] expected: bool) {
    let buf = FilterBuffer::from_bytes(input);
    assert_eq!(is_utf8(&buf), expected);
}

#[rstest]
#[case::maps_halfwidth_to_fullwidth("ｱｲｳ", "あいう")]
#[case::leaves_unmapped_chars_untouched("hello", "hello")]
#[case::maps_ascii_punctuation_to_fullwidth("a?b!", "a？b！")]
fn remap_katakana_cases(#[case] input: &str, #[case] expected: &str) {
    assert_eq!(remap_katakana(input), expected);
}

#[test]
fn from_bytes_caps_at_text_buffer_size() {
    let oversized = vec![b'x'; TEXT_BUFFER_SIZE + 1000];
    let buf = FilterBuffer::from_bytes(&oversized);
    assert_eq!(buf.len(), TEXT_BUFFER_SIZE);
}

#[test]
fn from_vec_caps_at_text_buffer_size_and_takes_ownership() {
    let buf = FilterBuffer::from_vec(vec![b'y'; TEXT_BUFFER_SIZE + 7]);
    assert_eq!(buf.len(), TEXT_BUFFER_SIZE);
}

#[test]
fn string_replacer_growth_is_capped_at_text_buffer_size() {
    let mut buf = FilterBuffer::from_bytes(&vec![b'a'; TEXT_BUFFER_SIZE]);
    string_replacer_bytes(&mut buf, b"a", b"aa");
    assert!(buf.len() <= TEXT_BUFFER_SIZE);
}

#[test]
fn as_utf16_view_matches_the_packed_units() {
    let units: [u16; 3] = [0x3042, b'Z' as u16, 0x30FC];
    let buf = FilterBuffer::from_utf16(&units);
    assert_eq!(&buf.as_utf16()[..], &units[..]);

    assert_eq!(buf.as_utf16(), units.to_vec());
}

#[test]
fn utf16_units_guards_survive_concurrent_lifetimes() {
    let a = FilterBuffer::from_bytes(&[0x41, 0x00]).as_utf16();
    let b = FilterBuffer::from_bytes(&[0x42, 0x00]).as_utf16();
    assert_eq!(&a[..], &[0x41]);
    assert_eq!(&b[..], &[0x42]);
    drop((a, b));

    let c = FilterBuffer::from_bytes(&[0x43, 0x00, 0xFF]).as_utf16();
    assert_eq!(&c[..], &[0x43]);
}

#[test]
fn into_owned_moves_the_allocation_out() {
    let units = FilterBuffer::from_utf16(&[b'a' as u16, b'b' as u16]).as_utf16();
    let owned: Vec<u16> = units.into_owned();
    assert_eq!(owned, vec![b'a' as u16, b'b' as u16]);
}

#[test]
fn all_ascii_utf16_bytes_matches_the_unit_view() {
    assert!(all_ascii_utf16_bytes(&[b'h', 0x00, b'i', 0x00]));

    assert!(!all_ascii_utf16_bytes(b"a\x00\x30\x30"));

    assert!(all_ascii_utf16_bytes(&[0x7F, 0x00]));
    assert!(!all_ascii_utf16_bytes(&[0x80, 0x00]));

    assert!(all_ascii_utf16_bytes(&[b'o', 0x00, b'k', 0x00, 0xAB]));

    assert!(all_ascii_utf16_bytes(&[]));
}

fn shiftjis_buffer(bytes: &[u8]) -> FilterBuffer {
    let mut buffer = FilterBuffer::from_bytes(bytes);
    buffer.set_shiftjis(true);
    buffer
}

#[test]
fn shiftjis_helpers_keep_trail_bytes() {
    type Op = fn(&mut FilterBuffer);
    let cases: [(Op, &[u8], &[u8]); 8] = [
        (
            |b| char_filter_bytes(b, b'\\'),
            b"\x83\x5c\x95\x5c\\",
            b"\x83\x5c\x95\x5c",
        ),
        (|b| char_filter_bytes(b, b'@'), b"\x81\x40@", b"\x81\x40"),
        (
            |b| char_replacer_bytes(b, b'{', b' '),
            b"\x83\x7b{",
            b"\x83\x7b ",
        ),
        (
            |b| chars_filter_bytes(b, b"|{"),
            b"\x83\x7c\x83\x7b|{",
            b"\x83\x7c\x83\x7b",
        ),
        (
            |b| string_filter_bytes(b, b"\\n"),
            b"\x83\x5cn\\n",
            b"\x83\x5cn",
        ),
        (
            |b| string_filter_between_bytes(b, b"{", b"}"),
            b"\x83\x7ba}{b}",
            b"\x83\x7ba}",
        ),
        (
            |b| string_char_replacer_bytes(b, b"@n", b'\n'),
            b"\x81\x40n@n",
            b"\x81\x40n\n",
        ),
        (
            |b| string_replacer_bytes(b, b"|n", b"\n"),
            b"\x83\x7cn|n",
            b"\x83\x7cn\n",
        ),
    ];
    for (op, input, expected) in cases {
        let mut buffer = shiftjis_buffer(input);
        op(&mut buffer);
        assert_eq!(buffer.as_bytes(), expected, "{input:x?}");
    }
}

#[test]
fn unflagged_and_half_character_patterns_stay_bytewise() {
    let mut plain = FilterBuffer::from_bytes(b"\x83\x5c");
    char_filter_bytes(&mut plain, b'\\');
    assert_eq!(plain.as_bytes(), b"\x83");
    let mut half = shiftjis_buffer(b"\x83\x5c");
    char_filter_bytes(&mut half, 0x83);
    assert_eq!(half.as_bytes(), b"\x5c");
}
