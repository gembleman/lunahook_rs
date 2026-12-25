use super::*;
use rstest::rstest;

#[test]
fn re_sub_bytes_replaces_all_matches_and_backrefs() {
    let out = re_sub_bytes(b"a<b>c<i>x</i>", "<.*?>", "");
    assert_eq!(out, b"acx");
    let out = re_sub_bytes(b"\\tg[name]text", r"\\tg\[(.*?)\]", "$1\n");
    assert_eq!(out, b"name\ntext");

    let out = re_sub_bytes(b"a\\ruby[12]b", r"\\\w+\[\d+\]", "");
    assert_eq!(out, b"ab");

    let out = re_sub_bytes(b"@x@y@", "@[^@]*@", "");
    assert_eq!(out, b"y@");
}

#[test]
fn re_sub_bytes_dot_matches_shift_jis_bytes() {
    let sjis = [
        b'@', b'*', b'n', b'a', b'm', b'e', b'@', b'0', b'0', b'@', 0x94, 0x41, 0x93, 0x42, 0x8d,
        0x5e, b'@', b'*', b'@',
    ];
    let out = re_sub_bytes(&sjis, r"@\*name@\d+@(.*?)@\*@", "$1");
    assert_eq!(out, [0x94, 0x41, 0x93, 0x42, 0x8d, 0x5e]);

    let out = re_sub_bytes(
        b"\x89\xd4\x8c\x91<ruby\x82\xa8\x82\xb1\x82\xb6>\x82\xa2\x82\xb9",
        "<.*?>",
        "",
    );
    assert_eq!(out, b"\x89\xd4\x8c\x91\x82\xa2\x82\xb9");
}

#[test]
fn re_sub_utf16_replaces_across_wide_text() {
    let wide: Vec<u16> = "pre $[name$/(role)$] post @note@".encode_utf16().collect();
    let out = re_sub_utf16(&wide, r"\$\[(.*?)\$/(.*?)\$\]", "$1");
    assert_eq!(String::from_utf16_lossy(&out), "pre name post @note@");
    let out = re_sub_utf16(&out, "@[^@]*@", "");
    assert_eq!(String::from_utf16_lossy(&out), "pre name post ");
}

#[test]
fn re_sub_utf16_handles_unicode_literals() {
    let wide: Vec<u16> = "a\u{3000}b\nc".encode_utf16().collect();
    let out = re_sub_utf16(&wide, "\u{3000}|\n", "");
    assert_eq!(String::from_utf16_lossy(&out), "abc");
}

#[test]
fn re_match_is_whole_string_not_search() {
    assert!(re_match_bytes(b"12345", r"\d+"));
    assert!(!re_match_bytes(b"12a45", r"\d+"));
    assert!(!re_match_bytes(b"abc", r"\d+"));

    let groups = re_match_captures_bytes(b"%A%Bx", r"(((%[A-Z]+)*)(.*?))").unwrap();
    assert_eq!(groups[1], b"%A%Bx");
}

#[test]
fn re_match_utf16_whole_string() {
    let wide: Vec<u16> = "12345".encode_utf16().collect();
    assert!(re_match_utf16(&wide, r"\d+"));
    let mixed: Vec<u16> = "12a".encode_utf16().collect();
    assert!(!re_match_utf16(&mixed, r"\d+"));
}

#[test]
fn re_search_finds_the_first_substring_and_its_groups() {
    assert!(re_search_bytes(b"abc123def", r"\d+"));
    assert!(!re_match_bytes(b"abc123def", r"\d+"));
    assert!(!re_search_bytes(b"nothing here", r"\d+"));

    let groups = re_search_captures_bytes(b"pre name='Aya' post", r"name='(.*?)'").unwrap();
    assert_eq!(groups[0], b"name='Aya'");
    assert_eq!(groups[1], b"Aya");

    let groups = re_search_captures_bytes(b"a1b2", r"(\d)").unwrap();
    assert_eq!(groups[1], b"1");

    assert_eq!(re_search_captures_bytes(b"xyz", r"\d+"), None);
}

#[test]
fn re_search_utf16_extracts_the_kirikiri_voice_line() {
    let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let line = wide("@voicetarget name='ゆかり（東北）' word='こんにちは'");
    let mc = re_search_captures_utf16(&line, r"@voice.*?name='(.*?)'.*?word='(.*?)'").unwrap();
    let name = re_sub_utf16(&mc[1], "（.*?）", "");
    let rebuilt: Vec<u16> = [name, wide("「"), mc[2].clone(), wide("」")].concat();
    assert_eq!(String::from_utf16_lossy(&rebuilt), "ゆかり「こんにちは」");

    assert_eq!(
        re_search_captures_utf16(&wide("@layout"), r"@voice.*?name='(.*?)'.*?word='(.*?)'"),
        None
    );

    assert!(re_search_utf16(&wide("読み込み"), "読み込み"));
}

#[test]
fn re_split_returns_the_parts_between_matches() {
    assert_eq!(
        re_split_bytes(b"a\\kb\\sc", r"(\\k|\\s)"),
        vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
    );

    assert_eq!(
        re_split_bytes(b"a\\k\\kb", r"(\\k|\\s)"),
        vec![b"a".to_vec(), b"".to_vec(), b"b".to_vec()]
    );
    assert_eq!(
        re_split_bytes(b"\\kx", r"(\\k|\\s)"),
        vec![b"".to_vec(), b"x".to_vec()]
    );
    assert_eq!(
        re_split_bytes(b"x\\s", r"(\\k|\\s)"),
        vec![b"x".to_vec(), b"".to_vec()]
    );

    assert_eq!(
        re_split_bytes(b"plain", r"(\\k|\\s)"),
        vec![b"plain".to_vec()]
    );
    assert_eq!(re_split_bytes(b"", r"(\\k|\\s)"), vec![b"".to_vec()]);

    assert_eq!(
        re_split_bytes(b"112223", r"(12)+"),
        vec![b"1".to_vec(), b"223".to_vec()]
    );

    let parts = re_split_utf16(&"x,y,".encode_utf16().collect::<Vec<u16>>(), ",");
    assert_eq!(
        parts,
        vec![
            "x".encode_utf16().collect::<Vec<u16>>(),
            "y".encode_utf16().collect::<Vec<u16>>(),
            Vec::<u16>::new()
        ]
    );
}

#[rstest]
#[case(b"0_MessageText,0", b"0_messagetext,0")]
#[case(b"_NaMeTeXt,", b"_nametext,")]
#[case(&[0x82, 0x60, b'A', b'_'], &[0x82, 0x60, b'a', b'_'])]
#[case(b"", b"")]
#[case(b"9_[", b"9_[")]
fn stolower_lowers_ascii_and_keeps_other_bytes(#[case] input: &[u8], #[case] expected: &[u8]) {
    assert_eq!(stolower_bytes(input), expected);
}

#[test]
fn start_end_with_bytes_and_utf16() {
    assert!(start_with_bytes(b"Characters/hero", b"Characters/"));
    assert!(start_with_bytes(b"Pictures/1.png", b"Pictures/"));
    assert!(start_with_bytes(b"Graphics/title", b"Graphics/"));
    assert!(!start_with_bytes(b"Data/Characters", b"Characters/"));
    assert!(!start_with_bytes(b"Char", b"Characters/"));

    assert!(end_with_bytes(b"file.dat", b".dat"));
    assert!(!end_with_bytes(b"file.data", b".dat"));

    let s: Vec<u16> = "abc\\n".encode_utf16().collect();
    assert!(start_with_utf16(
        &s,
        &"abc".encode_utf16().collect::<Vec<_>>()
    ));
    assert!(end_with_utf16(
        &s,
        &"\\n".encode_utf16().collect::<Vec<_>>()
    ));
}

#[rstest]
#[case(&[0x3042, 0xd83d, 0xde00, 0x41], &[0x3042, 0x1f600, 0x41])]
#[case(&[0xd800, 0x41], &[0x41])]
#[case(&[0xdc00, 0x42], &[0x42])]
#[case(&[0xdbff, 0xdfff], &[0x10ffff])]
#[case(&[], &[])]
fn utf16_to_utf32_merges_surrogates_and_drops_lone_ones(
    #[case] input: &[u16],
    #[case] expected: &[u32],
) {
    assert_eq!(utf16_to_utf32(input), expected);
}

#[rstest]
#[case(&[0x3042], &[0x3042])]
#[case(&[0x1f600], &[0xd83d, 0xde00])]
#[case(
    &[0x41, 0x3042, 0x10ffff, 0x1f600],
    &[0x41, 0x3042, 0xdbff, 0xdfff, 0xd83d, 0xde00]
)]
#[case(&[], &[])]
fn utf32_to_utf16_splits_surrogates_and_round_trips(
    #[case] input: &[u32],
    #[case] expected: &[u16],
) {
    let converted = utf32_to_utf16(input);
    assert_eq!(converted, expected);
    assert_eq!(utf16_to_utf32(&converted), input);
}

#[test]
fn wcasta_truncates_acastw_extends() {
    assert_eq!(
        wcasta(&"ASCII".encode_utf16().collect::<Vec<_>>()),
        b"ASCII"
    );

    assert_eq!(wcasta(&[0x3042, 0x41]), vec![0x42, 0x41]);
    assert_eq!(acastw(b"AB"), vec![0x41, 0x42]);
    assert_eq!(wcasta(&acastw(b"AB")), b"AB");
}

#[rstest]
#[case(b"a\nb\n", b"\n", &[&b"a"[..], &b"b"[..], &b""[..]])]
#[case(b"a\nb", b"\n", &[&b"a"[..], &b"b"[..]])]
#[case(b"a\n\nb", b"\n", &[&b"a"[..], &b""[..], &b"b"[..]])]
#[case(b"ab", b"", &[&b"ab"[..]])]
fn str_split_bytes_returns_expected_parts(
    #[case] input: &[u8],
    #[case] delimiter: &[u8],
    #[case] expected: &[&[u8]],
) {
    assert_eq!(str_split_bytes(input, delimiter), expected);
}

#[test]
fn str_split_utf16_keeps_a_trailing_empty_token() {
    let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let parts = str_split_utf16(&w("x,y,"), &[b',' as u16]);
    assert_eq!(parts, vec![w("x"), w("y"), w("")]);
}

#[test]
fn str_replace_shiftjis_keeps_characters_whose_bytes_match_the_pattern() {
    let removed = |text: &[u8], pattern: &[u8]| str_replace_shiftjis(text, pattern, b"");
    assert_eq!(removed(b"\x95\x5ck\\k", b"\\k"), b"\x95\x5ck");
    assert_eq!(removed(b"\x83\x40n@n", b"@n"), b"\x83\x40n");
    assert_eq!(removed(b"\x82\x81@\x81\x40", b"\x81\x40"), b"\x82\x81@");
    assert_eq!(
        str_replace_shiftjis(b"\x95\x5cn\\n", b"\\n", b"\n"),
        b"\x95\x5cn\n"
    );
}

#[test]
fn str_replace_replaces_all_non_overlapping() {
    assert_eq!(str_replace_bytes(b"a\r\nb\r\n", b"\r\n", b" "), b"a b ");

    assert_eq!(str_replace_bytes(b"aaa", b"aa", b"b"), b"ba");

    assert_eq!(str_replace_bytes(b"aaa", b"a", b"bb"), b"bbbbbb");

    assert_eq!(str_replace_bytes(b"abc", b"", b"x"), b"abc");

    let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    assert_eq!(
        str_replace_utf16(&w("a\nb"), &[b'\n' as u16], &w("@")),
        w("a@b")
    );
    assert_eq!(
        str_replace_utf32(&[1, 5, 1], &[1], &[7, 8]),
        vec![7, 8, 5, 7, 8]
    );
}

#[test]
fn commonparse_string_selects_the_encoding() {
    struct FakeCp932;
    impl CodepageConverter for FakeCp932 {
        fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
            match codepage {
                932 => match bytes {
                    [0x82, 0xa0] => Some(vec![0x3042]),
                    [b] if *b <= 127 => Some(vec![*b as u16]),
                    _ => None,
                },

                65001 => match bytes {
                    [0xe3, 0x81, 0x82] => Some(vec![0x3042]),
                    _ => Some(bytes.iter().map(|&b| b as u16).collect()),
                },
                _ => Some(bytes.iter().map(|&b| b as u16).collect()),
            }
        }
        fn from_wide(&self, _codepage: u32, text: &[u16]) -> Vec<u8> {
            text.iter().map(|&c| c as u8).collect()
        }
        fn get_acp(&self) -> u32 {
            932
        }
    }
    let convert = FakeCp932;

    let bytes: Vec<u8> = [0x3042u16, 0x41]
        .iter()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    assert_eq!(
        commonparse_string(&bytes, HookType::CODEC_UTF16, 0, 932, &convert),
        Some(vec![0x3042, 0x41])
    );

    let mut t32 = Vec::new();
    for &cp in &[0x3042u32, 0x1f600] {
        t32.extend_from_slice(&cp.to_le_bytes());
    }
    assert_eq!(
        commonparse_string(&t32, HookType::CODEC_UTF32, 0, 932, &convert),
        Some(vec![0x3042, 0xd83d, 0xde00])
    );

    assert_eq!(
        commonparse_string(&[0x82, 0xa0], HookType::empty(), 932, 0, &convert),
        Some(vec![0x3042])
    );

    assert_eq!(
        commonparse_string(&[0x82, 0xa0], HookType::empty(), 0, 932, &convert),
        Some(vec![0x3042])
    );

    assert_eq!(
        commonparse_string(b"\xe3\x81\x82", HookType::CODEC_UTF8, 0, 932, &convert),
        Some("あ".encode_utf16().collect())
    );

    assert_eq!(
        commonparse_string(&[0x82], HookType::empty(), 932, 0, &convert),
        None
    );
}

#[test]
fn re_sub_ansi_does_not_read_shift_jis_trail_bytes_as_syntax() {
    let hp = HookParam::default();
    let ruby = r"\{(.*?)/(.*?)\}";
    assert_eq!(
        re_sub_ansi(b"\x83\x7b{\x8a\xbf/\x82\xa9}\x83\x7d", &hp, ruby, Some(1)),
        b"\x83\x7b\x8a\xbf\x83\x7d"
    );
    assert_eq!(
        re_sub_ansi(
            b"[\x82\xa9\x83\x7c|\x83\x5d]a",
            &hp,
            r"\[.+?\|(.+?)\]",
            Some(1)
        ),
        b"\x83\x5da"
    );
    assert_eq!(
        re_sub_ansi(b"\x81\x40v1@v2b", &hp, r"@v\d+", None),
        b"\x81\x40v1b"
    );
    assert_eq!(re_sub_ansi(b"\x83", &hp, ruby, Some(1)), b"\x83");
}

#[test]
fn re_sub_ansi_keeps_utf8_and_other_codepages_unmasked() {
    let utf8 = HookParam {
        flags: HookType::CODEC_UTF8,
        ..HookParam::default()
    };
    let chinese = HookParam {
        codepage: 936,
        ..HookParam::default()
    };
    for hp in [&utf8, &chinese] {
        assert_eq!(
            re_sub_ansi(b"\xe3\x81\x82{a/b}", hp, r"\{(.*?)/(.*?)\}", Some(1)),
            b"\xe3\x81\x82a"
        );
    }
}
