use super::*;

struct FakeRelative;

impl AddressToModule for FakeRelative {
    fn module_of(&self, address: usize) -> Option<(String, usize)> {
        match address {
            0x1000 => Some(("game.dll".to_string(), 0x1000)),
            _ => None,
        }
    }
}

fn raw(address: u64, hook_type: u64) -> RawHookParam {
    RawHookParam {
        address,
        hook_type,
        ..RawHookParam::default()
    }
}

fn set_module(hp: &mut RawHookParam, module: &str) {
    for (index, unit) in module.encode_utf16().enumerate() {
        hp.module[index] = unit;
    }
}

fn set_function(hp: &mut RawHookParam, function: &str) {
    for (index, byte) in function.as_bytes().iter().enumerate() {
        hp.function[index] = *byte;
    }
}

fn string_flags() -> u64 {
    (HookType::USING_STRING | HookType::CODEC_UTF16).bits()
}

#[test]
fn plain_string_hook() {
    let mut hp = raw(0x2000, string_flags());
    hp.offset = 8;
    assert_eq!(generate(&hp, &FakeRelative), "HQ8@2000");
}

#[test]
fn address_is_relativized_with_module() {
    let hp = raw(0x1000, string_flags());
    assert_eq!(generate(&hp, &FakeRelative), "HQ0@0:game.dll");
}

#[test]
fn unmapped_address_stays_absolute() {
    let hp = raw(0x2000, string_flags());
    assert_eq!(generate(&hp, &FakeRelative), "HQ0@2000");
}

#[test]
fn existing_module_offset_skips_relativization() {
    let mut hp = raw(0x1000, string_flags() | HookType::MODULE_OFFSET.bits());
    set_module(&mut hp, "game.dll");
    assert_eq!(generate(&hp, &FakeRelative), "HQ0@1000:game.dll");
}

#[test]
fn function_offset_emits_function_tail() {
    let mut hp = raw(
        0x1000,
        string_flags() | HookType::MODULE_OFFSET.bits() | HookType::FUNCTION_OFFSET.bits(),
    );
    set_module(&mut hp, "game.dll");
    set_function(&mut hp, "GameFunc");
    assert_eq!(generate(&hp, &FakeRelative), "HQ0@1000:game.dll:GameFunc");
}

#[test]
fn negative_offsets_get_the_ith_agth_correction() {
    let mut hp = raw(0x2000, string_flags());
    hp.offset = -80;
    assert_eq!(generate(&hp, &FakeRelative), "HQ-4C@2000");
}

#[test]
fn split_and_indirection_segments() {
    let mut hp = raw(
        0x2000,
        string_flags()
            | HookType::DATA_INDIRECT.bits()
            | HookType::USING_SPLIT.bits()
            | HookType::SPLIT_INDIRECT.bits(),
    );
    hp.offset = 0;
    hp.index = 0x18;
    hp.split = -32;
    hp.split_index = 4;
    assert_eq!(generate(&hp, &FakeRelative), "HQ0*18:-1C*4@2000");
}

#[test]
fn codepage_padding_and_suffix_letters() {
    let mut hp = raw(0x2000, HookType::USING_STRING.bits());
    hp.codepage = 932;
    hp.padding = 0x10;
    hp.hook_type |= HookType::FULL_STRING.bits() | HookType::NO_CONTEXT.bits();
    hp.offset = 0;

    assert_eq!(generate(&hp, &FakeRelative), "HSFN932#10+0@2000");
}

#[test]
fn foreign_callbacks_emit_x() {
    let mut hp = raw(0x2000, string_flags());
    hp.filter_fun = 0x1234;
    assert_eq!(generate(&hp, &FakeRelative), "HQX0@2000");
}

#[test]
fn embed_prefixes_and_break_point() {
    let embed = HookType::EMBED_ABLE.bits();

    let hp = raw(
        0x2000,
        string_flags()
            | embed
            | HookType::EMBED_DYNA_SJIS.bits()
            | HookType::EMBED_AFTER_NEW.bits(),
    );
    assert_eq!(generate(&hp, &FakeRelative), "EDNHQ0@2000");

    let mut hp = raw(0x2000, string_flags() | embed);
    hp.embed_fun = 0x5678;
    assert_eq!(generate(&hp, &FakeRelative), "EXHQ0@2000");

    let hp = raw(
        0x2000,
        string_flags() | embed | HookType::EMBED_AFTER_OVERWRITE.bits(),
    );
    assert_eq!(generate(&hp, &FakeRelative), "EOHQ0@2000");

    let hp = raw(0x2000, string_flags() | HookType::BREAK_POINT.bits());
    assert_eq!(generate(&hp, &FakeRelative), "BQ0@2000");
}

#[test]
fn codec_letters_without_string() {
    let hp = raw(0x2000, HookType::CODEC_UTF16.bits());
    assert_eq!(generate(&hp, &FakeRelative), "HW0@2000");
    let hp = raw(0x2000, HookType::CODEC_UTF8.bits());
    assert_eq!(generate(&hp, &FakeRelative), "HC0@2000");
    let hp = raw(0x2000, HookType::CODEC_UTF32.bits());
    assert_eq!(generate(&hp, &FakeRelative), "HI0@2000");
    let hp = raw(0x2000, HookType::CODEC_ANSI_BE.bits());
    assert_eq!(generate(&hp, &FakeRelative), "HA0@2000");
    let hp = raw(0x2000, 0);
    assert_eq!(generate(&hp, &FakeRelative), "HB0@2000");
}

#[test]
fn string_letters_cover_csharp_and_codecs() {
    let csharp = HookType::USING_STRING.bits() | HookType::CSHARP_STRING.bits();
    let hp = raw(0x2000, csharp);
    assert_eq!(generate(&hp, &FakeRelative), "HM0@2000");

    let utf8 = HookType::USING_STRING.bits() | HookType::CODEC_UTF8.bits();
    let hp = raw(0x2000, utf8);
    assert_eq!(generate(&hp, &FakeRelative), "HV0@2000");

    let utf32 = HookType::USING_STRING.bits() | HookType::CODEC_UTF32.bits();
    let hp = raw(0x2000, utf32);
    assert_eq!(generate(&hp, &FakeRelative), "HU0@2000");

    let ansi = HookType::USING_STRING.bits();
    let hp = raw(0x2000, ansi);
    assert_eq!(generate(&hp, &FakeRelative), "HS0@2000");
}

#[test]
fn direct_read_takes_the_r_code() {
    let hp = raw(
        0x1000,
        HookType::DIRECT_READ.bits() | HookType::CODEC_UTF16.bits(),
    );
    assert_eq!(generate(&hp, &FakeRelative), "RQ@1000");

    let mut hp = raw(0x1000, HookType::DIRECT_READ.bits());
    hp.codepage = 932;
    assert_eq!(generate(&hp, &FakeRelative), "RS932#@1000");
}

#[test]
fn jit_suffixes() {
    let mut hp = raw(0, HookType::USING_STRING.bits());
    hp.jittype = JitType::YUZU;
    hp.emu_addr = 0x1234;
    assert_eq!(generate(&hp, &FakeRelative), "HS0@1234:JIT:YUZU");

    let mut hp = raw(0, HookType::USING_STRING.bits());
    hp.jittype = JitType::UNITY;
    set_function(&mut hp, "DrawString");
    assert_eq!(generate(&hp, &FakeRelative), "HS0@DrawString:JIT:UNITY");

    let mut hp = raw(0, HookType::DIRECT_READ.bits());
    hp.jittype = JitType::VITA3K;
    hp.emu_addr = 0x99;
    assert_eq!(generate(&hp, &FakeRelative), "RS@99:EMUMEM:VITA3K");

    let mut hp = raw(0x7777, HookType::DIRECT_READ.bits());
    hp.jittype = JitType::RPCS3;
    hp.emu_addr = 0x99;
    assert_eq!(generate(&hp, &FakeRelative), "RS@7777");
}

#[test]
fn hex_string_matches_the_c_format() {
    assert_eq!(hex_string(0), "0");
    assert_eq!(hex_string(8), "8");
    assert_eq!(hex_string(0x1c), "1C");
    assert_eq!(hex_string(-76), "-4C");
    assert_eq!(hex_string(-1), "-1");
    assert_eq!(hex_string(i64::MIN), "-8000000000000000");
}

fn w(code: &str) -> Vec<u16> {
    code.encode_utf16().collect()
}

#[test]
fn parse_basic_hcode() {
    let hp = parse(&w("HB0@1234")).unwrap();
    assert_eq!(hp.address, 0x1234);
    assert_eq!(hp.offset, 0);
    assert_eq!(hp.hook_type, 0);

    let hp = parse(&w("LHB0@1000")).unwrap();
    assert!(HookType::from_bits_truncate(hp.hook_type).contains(HookType::HOOK_RETURN));
}

#[test]
fn parse_full_hcode() {
    let hp = parse(&w("HVFN932#10+2A0*4:8*2@1234:game.dll:GameFunc")).unwrap();
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(flags.contains(HookType::USING_STRING | HookType::CODEC_UTF8));
    assert!(flags.contains(HookType::FULL_STRING));
    assert!(flags.contains(HookType::NO_CONTEXT));
    assert!(
        flags.contains(HookType::DATA_INDIRECT | HookType::USING_SPLIT | HookType::SPLIT_INDIRECT)
    );
    assert_eq!(hp.codepage, 932);
    assert_eq!(hp.padding, 0x10);
    assert_eq!(hp.offset, 0x2a0);
    assert_eq!(hp.index, 4);
    assert_eq!(hp.split, 8);
    assert_eq!(hp.split_index, 2);
    assert_eq!(hp.address, 0x1234);
    assert!(flags.contains(HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET));
    let module: String = hp
        .module
        .iter()
        .take_while(|&&u| u != 0)
        .map(|&u| u as u8 as char)
        .collect();
    assert_eq!(module, "game.dll");
    let function: String = hp
        .function
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    assert_eq!(function, "GameFunc");
}

#[test]
fn parse_applies_the_ith_register_correction() {
    let hp = parse(&w("HB-8@1000")).unwrap();
    assert_eq!(hp.offset, -12);
    let hp = parse(&w("HB0@1000")).unwrap();
    assert_eq!(hp.offset, 0);
}

#[test]
fn at_tail_shapes_pin_the_regex_backtracking() {
    let hp = parse(&w("HB0@1000")).unwrap();
    assert_eq!(hp.address, 0x1000);
    assert!(
        !HookType::from_bits_truncate(hp.hook_type)
            .contains(HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET)
    );

    assert!(parse(&w("HB0@1000:")).is_none());

    let hp = parse(&w("HB0@1000::")).unwrap();
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(flags.contains(HookType::MODULE_OFFSET));
    assert!(!flags.contains(HookType::FUNCTION_OFFSET));
    assert_eq!(module_str(&hp), ":");

    let hp = parse(&w("HB0@1000::x")).unwrap();
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(flags.contains(HookType::MODULE_OFFSET));
    assert!(!flags.contains(HookType::FUNCTION_OFFSET));
    assert_eq!(module_str(&hp), ":x");
    let hp = parse(&w("HB0@1000:a")).unwrap();
    assert!(HookType::from_bits_truncate(hp.hook_type).contains(HookType::MODULE_OFFSET));
    assert_eq!(module_str(&hp), "a");
    let hp = parse(&w("HB0@1000:a:b:c")).unwrap();
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(flags.contains(HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET));
    assert_eq!(module_str(&hp), "a");
    assert_eq!(function_str(&hp), "b:c");
    let hp = parse(&w("HB0@1000:a:b:c:d")).unwrap();
    assert_eq!(module_str(&hp), "a");
    assert_eq!(function_str(&hp), "b:c:d");

    let hp = parse(&w("HB0@1000:a:")).unwrap();
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(flags.contains(HookType::MODULE_OFFSET));
    assert!(!flags.contains(HookType::FUNCTION_OFFSET));
    assert_eq!(module_str(&hp), "a:");
}

#[test]
fn consume_hex_tolerates_whitespace_sign_and_prefix_like_stoi() {
    assert_eq!(consume_hex(&w("10")), Some((0x10, 2)));
    assert_eq!(consume_hex(&w(" 10")), Some((0x10, 3)));
    assert_eq!(consume_hex(&w("\t\n\u{b}\u{c}\r 1A")), Some((0x1A, 8)));
    assert_eq!(consume_hex(&w("+10")), Some((0x10, 3)));
    assert_eq!(consume_hex(&w("-10")), Some((-0x10, 3)));
    assert_eq!(consume_hex(&w("-0x10")), Some((-0x10, 5)));
    assert_eq!(consume_hex(&w("0x10")), Some((0x10, 4)));
    assert_eq!(consume_hex(&w("0X10")), Some((0x10, 4)));

    assert_eq!(consume_hex(&w("")), Some((0, 0)));
    assert_eq!(consume_hex(&w("+")), Some((0, 0)));
    assert_eq!(consume_hex(&w("-")), Some((0, 0)));
    assert_eq!(consume_hex(&w(":5")), Some((0, 0)));

    assert_eq!(consume_hex(&w("0:")), Some((0, 1)));
}

#[test]
fn parse_accepts_stoi_style_offsets() {
    assert_eq!(parse(&w("HB+8@1000")).unwrap().offset, 8);
    assert_eq!(parse(&w("HB 8@1000")).unwrap().offset, 8);
    assert_eq!(parse(&w("HB0x8@1000")).unwrap().offset, 8);
    assert_eq!(parse(&w("HB0X8@1000")).unwrap().offset, 8);
}

#[test]
fn parse_rejects_consume_hex_int_overflow() {
    assert!(parse(&w("HB80000000@1000")).is_none());
    assert!(parse(&w("HBFFFFFFFF@1000")).is_none());
    assert!(parse(&w("HB-80000001@1000")).is_none());
    assert_eq!(parse(&w("HB7FFFFFFF@1000")).unwrap().offset, 0x7FFFFFFF);

    let hp = parse(&w("HB-80000000@1000")).unwrap();
    assert_eq!(hp.offset, i32::MIN.wrapping_sub(4));

    assert!(parse(&w("HB0*80000001@1000")).is_none());
    assert!(parse(&w("HB0:80000000@1000")).is_none());
    assert!(parse(&w("HB0:0*80000001@1000")).is_none());
}

#[test]
fn numeric_segments_reject_overflow_instead_of_wrapping() {
    assert_eq!(
        parse(&w("HS2147483647#@1000")).unwrap().codepage,
        2147483647
    );
    assert!(parse(&w("HS2147483648#@1000")).is_none());
    assert!(parse(&w("HS99999999999#@1000")).is_none(), "11 digits");

    assert_eq!(
        parse(&w("HB7FFFFFFFFFFFFFFF+0@1000")).unwrap().padding,
        i64::MAX as u64
    );
    assert!(parse(&w("HB8000000000000000+0@1000")).is_none());
    assert!(parse(&w("HBFFFFFFFFFFFFFFFF+0@1000")).is_none());

    assert_eq!(parse(&w("RS@FFFFFFFFFFFFFFFF")).unwrap().address, u64::MAX);
    assert!(parse(&w("RS@10000000000000000")).is_none(), "17 digits");
    assert!(parse(&w("HB0@10000000000000000")).is_none(), "17 digits");
}

#[test]
fn parse_trims_the_full_iswspace_set_only() {
    let hp = parse(&w(" \t\n\u{b}\u{c}\rHQ0@2000 \t\n\u{b}\u{c}\r")).unwrap();
    assert_eq!(hp.address, 0x2000);

    assert!(parse(&w("\u{2009}HB0@1000")).is_none());
}

#[test]
fn parse_rcode_variants() {
    let hp = parse(&w("RS932#@1000")).unwrap();
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(flags.contains(HookType::DIRECT_READ));
    assert!(!flags.contains(HookType::CODEC_UTF16));
    assert_eq!(hp.codepage, 932);
    assert_eq!(hp.address, 0x1000);
    let hp = parse(&w("RQ@1000")).unwrap();
    assert!(HookType::from_bits_truncate(hp.hook_type).contains(HookType::CODEC_UTF16));
    assert!(
        HookType::from_bits_truncate(parse(&w("RU@1000")).unwrap().hook_type)
            .contains(HookType::CODEC_UTF32)
    );
    assert!(
        HookType::from_bits_truncate(parse(&w("RV@1000")).unwrap().hook_type)
            .contains(HookType::CODEC_UTF8)
    );

    let hp = parse(&w("RS@1000:JIT:PCSX2")).unwrap();
    assert_eq!(hp.jittype, JitType::PCSX2);
    assert_eq!(hp.emu_addr, 0x1000);
    assert_eq!(hp.address, 0);
    let hp = parse(&w("RS@1000:JIT:RPCS3")).unwrap();
    assert_eq!(hp.jittype, JitType::RPCS3);

    assert!(parse(&w("RS@1000:JIT:YUZU")).is_none());

    assert!(parse(&w("R@1000")).is_none());
    assert!(parse(&w("RX@1000")).is_none());
}

#[test]
fn parse_ecode_sets_embed_bits() {
    let hp = parse(&w("EDNHB0@1000")).unwrap();
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(flags.contains(HookType::EMBED_ABLE));
    assert!(flags.contains(HookType::EMBED_DYNA_SJIS));
    assert!(flags.contains(HookType::EMBED_AFTER_NEW));
    assert_eq!(hp.address, 0x1000);

    let hp = parse(&w("EOHB0@1000")).unwrap();
    assert!(HookType::from_bits_truncate(hp.hook_type).contains(HookType::EMBED_AFTER_OVERWRITE));

    let hp = parse(&w("ESHB0@1000")).unwrap();
    assert!(!HookType::from_bits_truncate(hp.hook_type).contains(HookType::EMBED_AFTER_NEW));
}

#[test]
fn parse_jit_tail_clears_address_and_module() {
    let hp = parse(&w("HB0@1000:JIT:YUZU")).unwrap();
    assert_eq!(hp.jittype, JitType::YUZU);
    assert_eq!(hp.emu_addr, 0x1000);
    assert_eq!(hp.address, 0);
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(!flags.contains(HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET));
    assert!(hp.module.iter().all(|&u| u == 0));
    assert!(hp.function.iter().all(|&b| b == 0));
}

#[test]
fn parse_unity_keeps_the_function_name() {
    let hp = parse(&w("HV@MyClass:MyMethod:JIT:UNITY")).unwrap();
    assert_eq!(hp.jittype, JitType::UNITY);
    assert_eq!(hp.address, 0);
    let function: String = hp
        .function
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    assert_eq!(function, "MyClass:MyMethod");
}

#[test]
fn parse_w_sets_both_codec_bits_like_the_original_fallthrough() {
    let hp = parse(&w("HW0@1000")).unwrap();
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(flags.contains(HookType::CODEC_UTF16 | HookType::CODEC_UTF8));
}

#[test]
fn parse_strips_agth_comments_and_trims() {
    let hp = parse(&w("/BB0@1000/trailing garbage")).unwrap();
    assert_eq!(hp.address, 0x1000);
    assert!(HookType::from_bits_truncate(hp.hook_type).contains(HookType::BREAK_POINT));
    let hp = parse(&w("  HQ0@2000  ")).unwrap();
    assert_eq!(hp.address, 0x2000);
}

#[test]
fn parse_rejects_malformed_codes() {
    assert!(parse(&w("")).is_none());
    assert!(parse(&w("H")).is_none());
    assert!(parse(&w("HX0@1000")).is_none(), "unknown codec letter");
    assert!(parse(&w("HB0@1234:")).is_none(), "lone trailing colon");
    assert!(parse(&w("HB0")).is_none(), "missing @tail");
    assert!(parse(&w("HB0@")).is_none(), "missing address digits");
    assert!(parse(&w("HB0@1234XYZ")).is_none(), "garbage after address");
}

#[test]
fn parse_round_trips_with_generate() {
    let mut hp = raw(0x1000, string_flags());
    hp.hook_type |= HookType::MODULE_OFFSET.bits() | HookType::FUNCTION_OFFSET.bits();
    hp.offset = -8;
    hp.split = -8;
    hp.hook_type |= HookType::USING_SPLIT.bits();
    hp.index = 3;
    hp.hook_type |= HookType::DATA_INDIRECT.bits();
    set_module(&mut hp, "game.dll");
    set_function(&mut hp, "GameFunc");
    let code = generate(&hp, &FakeRelative);
    let parsed = parse(&w(&code)).unwrap();
    assert_eq!(parsed.hook_type, hp.hook_type, "code: {code}");
    assert_eq!(parsed.address, hp.address);
    assert_eq!(parsed.offset, hp.offset);
    assert_eq!(parsed.split, hp.split);
    assert_eq!(parsed.index, hp.index);
    let module: String = parsed
        .module
        .iter()
        .take_while(|&&u| u != 0)
        .map(|&u| u as u8 as char)
        .collect();
    assert_eq!(module, "game.dll");
    let function: String = parsed
        .function
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    assert_eq!(function, "GameFunc");

    let mut hp = raw(0x7777, HookType::DIRECT_READ.bits());
    hp.hook_type |= HookType::CODEC_UTF16.bits();
    let code = generate(&hp, &FakeRelative);
    assert_eq!(code, "RQ@7777");
    let parsed = parse(&w(&code)).unwrap();
    assert_eq!(parsed.hook_type, hp.hook_type);
    assert_eq!(parsed.address, hp.address);
}

#[test]
fn codec_and_jit_table_round_trips_every_combination() {
    let us = HookType::USING_STRING.bits();
    let combos: &[(u64, char)] = &[
        (
            us | HookType::CSHARP_STRING.bits() | HookType::CODEC_UTF16.bits(),
            'M',
        ),
        (us | HookType::CODEC_UTF16.bits(), 'Q'),
        (us | HookType::CODEC_UTF8.bits(), 'V'),
        (us | HookType::CODEC_UTF32.bits(), 'U'),
        (us, 'S'),
        (
            HookType::CODEC_UTF16.bits() | HookType::CODEC_UTF8.bits(),
            'W',
        ),
        (HookType::CODEC_UTF8.bits(), 'C'),
        (HookType::CODEC_UTF32.bits(), 'I'),
        (HookType::CODEC_ANSI_BE.bits(), 'A'),
        (0, 'B'),
    ];
    for &(flags, letter) in combos {
        let hp = raw(0x2000, flags);
        let code = generate(&hp, &FakeRelative);
        assert_eq!(
            code.chars().nth(1),
            Some(letter),
            "flags {flags:#x} should generate letter {letter}, got {code}"
        );
        let parsed = parse(&w(&code)).unwrap();
        assert_eq!(parsed.hook_type, flags, "round trip for letter {letter}");
    }

    let jit_suffixes: &[(JitType, &str)] = &[
        (JitType::YUZU, ":JIT:YUZU"),
        (JitType::PPSSPP, ":JIT:PPSSPP"),
        (JitType::VITA3K, ":JIT:VITA3K"),
        (JitType::PCSX2, ":JIT:PCSX2"),
        (JitType::RPCS3, ":JIT:RPCS3"),
    ];
    for &(jittype, suffix) in jit_suffixes {
        let mut hp = raw(0, HookType::USING_STRING.bits());
        hp.jittype = jittype;
        hp.emu_addr = 0x1234;
        let code = generate(&hp, &FakeRelative);
        assert!(
            code.ends_with(suffix),
            "code {code} should end with {suffix}"
        );
        let parsed = parse(&w(&code)).unwrap();
        assert_eq!(parsed.jittype, jittype);
        assert_eq!(parsed.emu_addr, 0x1234);
    }

    let mut hp = raw(0, HookType::USING_STRING.bits());
    hp.jittype = JitType::UNITY;
    set_function(&mut hp, "DrawString");
    let code = generate(&hp, &FakeRelative);
    assert!(code.ends_with(":JIT:UNITY"));
    let parsed = parse(&w(&code)).unwrap();
    assert_eq!(parsed.jittype, JitType::UNITY);
}
