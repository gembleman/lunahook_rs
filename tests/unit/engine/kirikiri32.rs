use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{Architecture, ScanEvidence};
use crate::filters::FilterBuffer;
use crate::params::HookParam;

fn range(base: usize, len: usize) -> ScanRange {
    ScanRange::new(base, vec![0xCC; len], true).unwrap()
}

fn poke(range: &mut ScanRange, at: usize, bytes: &[u8]) {
    let off = at - range.base;
    std::sync::Arc::make_mut(&mut range.bytes)[off..off + bytes.len()].copy_from_slice(bytes);
}

const FUN: usize = 0x7612_3456;
const BASE: usize = 0x0040_0000;

fn filtered(input: &str) -> String {
    let mut buffer = FilterBuffer::from_utf16(&input.encode_utf16().collect::<Vec<_>>());
    kirikiri4_filter(
        &mut buffer,
        &HookConfig::kagparser("KAGParser.dll")
            .hook_param(1)
            .unwrap(),
    );
    String::from_utf16_lossy(&buffer.as_utf16())
}

#[test]
fn kagparser_filter_captures_voice_and_removes_parenthetical_name() {
    assert_eq!(
        filtered("@voice name='ゆかり（東北）' word='こんにちは'"),
        "ゆかり「こんにちは」"
    );
    assert_eq!(filtered("@layout"), "");
}

#[test]
fn kagparser_filter_applies_all_tag_rules() {
    assert_eq!(filtered("[>>]名前[<<][c]"), "「名前」");
    assert_eq!(filtered("[text]本文"), "本文");
    assert_eq!(filtered("[tag]"), "");
    assert_eq!(filtered("]noise"), "");
    assert_eq!(filtered(" : noise : "), "");
    assert_eq!(filtered(" line offset "), "");
    assert_eq!(filtered(" a"), "");
    assert_eq!(filtered("a"), "");
}

fn filtered_krkr2wcs(input: &str) -> String {
    let mut buffer = FilterBuffer::from_utf16(&input.encode_utf16().collect::<Vec<_>>());
    krkr2wcs_filter(&mut buffer, &HookParam::default());
    String::from_utf16_lossy(&buffer.as_utf16())
}

#[test]
fn krkr2wcs_filter_preserves_read_side_rules() {
    assert_eq!(filtered_krkr2wcs("hello"), "");
    assert_eq!(filtered_krkr2wcs("script.ks"), "");
    assert_eq!(
        filtered_krkr2wcs("@voice name='ゆかり（東北）' word='こんにちは'"),
        "ゆかり「こんにちは」"
    );
    assert_eq!(filtered_krkr2wcs("読み込み"), "");
    assert_eq!(filtered_krkr2wcs("本文[np]"), "本文");
    assert_eq!(filtered_krkr2wcs("本文[r]"), "本文");
    assert_eq!(filtered_krkr2wcs("本文[ruby text=\"ふりがな\"]"), "本文");
    assert_eq!(filtered_krkr2wcs("本文[ch text=\"かな\"]"), "本文かな");
}

#[test]
fn krkr2wcs_filter_keeps_a_line_that_closes_a_paragraph() {
    assert_eq!(
        filtered_krkr2wcs("鬱々としたものを感じていた。[l][r]"),
        "鬱々としたものを感じていた。"
    );
    assert_eq!(filtered_krkr2wcs("「はぁ～…」[lr]"), "「はぁ～…」");
    assert_eq!(
        filtered_krkr2wcs("今すぐに帰りたい……それもダッシュで。[pcms]"),
        "今すぐに帰りたい……それもダッシュで。"
    );
    assert_eq!(filtered_krkr2wcs("[l][r]"), "");
    assert_eq!(filtered_krkr2wcs("本文 %f[r]"), "");
}

#[test]
fn krkr2wcs_uses_bytes2_before_bytes_and_keeps_offsets() {
    let base = BASE;
    let bytes2 = BytePattern::parse(KRKR2WCS_BYTES2)
        .unwrap()
        .bytes()
        .to_vec();
    let bytes = BytePattern::parse(KRKR2WCS_BYTES).unwrap().bytes().to_vec();
    let mut image = vec![0x90; 0x200];
    image[0x20..0x20 + bytes.len()].copy_from_slice(&bytes);
    image[0x100..0x100 + bytes2.len()].copy_from_slice(&bytes2);
    let range = ScanRange::new(base, image, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let found = discover_krkr2wcs(&input);
    let candidates = found.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.flags.contains(HookType::EMBED_ABLE));

    let fallback_range = ScanRange::new(
        base,
        {
            let mut image = vec![0x90; 0x100];
            image[0x20..0x20 + bytes.len()].copy_from_slice(&bytes);
            image
        },
        true,
    )
    .unwrap();
    let fallback = discover_krkr2wcs(&ScanEvidence::new(Architecture::X86, vec![fallback_range]));
    let hp = fallback.candidates()[0]
        .config
        .hook_param(base + 0x20)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(!hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
}

#[test]
fn kirikiri_z2_finds_function_and_keeps_original_hook_shape() {
    let pattern = BytePattern::parse(KIRIKIRI_Z2_BYTES).unwrap();
    let mut image = vec![0x41; 0x200];
    image[0x0c..0x10].copy_from_slice(&[0xcc; 4]);
    image[0x10] = 0x55;
    image[0x5f..0x5f + pattern.len()].copy_from_slice(pattern.bytes());
    let range = ScanRange::new(BASE, image, true).unwrap();
    let evidence = ScanEvidence::new(Architecture::X86, vec![range]);

    let found = discover_kirikiri_z2(&evidence).unwrap();
    assert_eq!(found.address, BASE + 0x10);
    let hp = found.config.hook_param(found.address).unwrap();
    assert_eq!(hp.offset, Register::Ecx.reg_offset());
    assert_eq!(hp.split, Register::Ecx.reg_offset());
    assert_eq!(hp.index, 0x14);
    assert_eq!(hp.split_index, 0);
    assert_eq!(
        hp.flags,
        HookType::CODEC_UTF16
            | HookType::DATA_INDIRECT
            | HookType::USING_SPLIT
            | HookType::SPLIT_INDIRECT
    );
}

fn range_with_enclosed_pattern(signature: &str, pattern_offset: usize) -> ScanEvidence {
    let pattern = BytePattern::parse(signature).unwrap();
    let mut image = vec![0x41; 0x400];
    image[0x0c..0x10].copy_from_slice(&[0xcc; 4]);
    image[0x10] = 0x55;
    image[pattern_offset..pattern_offset + pattern.len()].copy_from_slice(pattern.bytes());
    ScanEvidence::new(
        Architecture::X86,
        vec![ScanRange::new(BASE, image, true).unwrap()],
    )
}

#[test]
fn kirikiri_zx_and_krkrz2_keep_original_sources() {
    let zx = discover_kirikiri_zx(&range_with_enclosed_pattern(KIRIKIRI_ZX_BYTES, 0x80)).unwrap();
    assert_eq!(zx.address, BASE + 0x10);
    let zx_hp = zx.config.hook_param(zx.address).unwrap();
    assert_eq!(zx_hp.offset, 8);
    assert!(zx_hp.flags.contains(HookType::USING_STRING));
    assert!(zx_hp.flags.contains(HookType::CODEC_UTF16));

    let z2 = discover_krkrz2(&range_with_enclosed_pattern(KRKRZ2_BYTES, 0x80)).unwrap();
    assert_eq!(z2.address, BASE + 0x10);
    let z2_hp = z2.config.hook_param(z2.address).unwrap();
    assert_eq!(z2_hp.offset, Register::Edx.reg_offset());
    assert!(z2_hp.flags.contains(HookType::USING_STRING));
    assert!(z2_hp.flags.contains(HookType::CODEC_UTF16));
}

#[test]
fn embed_krkrz_finds_utf8_decoder_shape() {
    let mut image = vec![0x41; 0x8000];
    let mut cursor = 0x20;
    image[cursor..cursor + 4].copy_from_slice(&[0x8b, 0xc1, 0x8a, 0x06]);
    cursor += 4;
    for limit in [0x80, 0xc2, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe] {
        image[cursor..cursor + 2].copy_from_slice(&[0x3c, limit]);
        cursor += 2;
    }
    let evidence = ScanEvidence::new(
        Architecture::X86,
        vec![ScanRange::new(BASE, image, true).unwrap()],
    );
    let found = discover_embed_krkrz(&evidence);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].address, BASE + 0x20);
    let hp = found[0].config.hook_param(found[0].address).unwrap();
    assert_eq!(hp.offset, Register::Ecx.reg_offset());
    assert!(hp.flags.contains(HookType::CODEC_UTF8));
    assert!(hp.flags.contains(HookType::USING_STRING));
}

#[test]
fn text_render_prefers_eax_pattern() {
    let pattern = BytePattern::parse(TEXT_RENDER_BYTES).unwrap();
    let mut image = vec![0x41; 0x100];
    image[0x20..0x20 + pattern.len()].copy_from_slice(pattern.bytes());
    let range = ScanRange::new(BASE, image, true).unwrap();
    let found = discover_text_render(&[range]).unwrap();
    assert_eq!(found.address, BASE + 0x20);
    let hp = found.config.hook_param(found.address).unwrap();
    assert_eq!(hp.offset, Register::Eax.reg_offset());
    assert!(hp.flags.contains(HookType::USING_STRING));
}

#[test]
fn text_render3_resolves_one_of_three_string_pushes() {
    let data_base = BASE + 0x2000;
    let mut code = vec![0x41; 0x1000];
    let tail = BytePattern::parse(TEXT_RENDER3_TAIL).unwrap();
    for (function, push) in [(0x100usize, 0x110usize), (0x200, 0x210), (0x300, 0x310)] {
        code[function - 4..function].copy_from_slice(&[0xcc; 4]);
        code[function] = 0x55;
        code[push..push + tail.len()].copy_from_slice(tail.bytes());
        code[push] = 0x68;
        code[push + 1..push + 5].copy_from_slice(&(data_base as u32).to_le_bytes());
        code[push + 5] = 0xe8;
        code[push + 10..push + 13].copy_from_slice(&[0x83, 0xc4, 0x04]);
        code[push + 19] = 0xff;
    }
    let call = BASE + 0x800;
    code[0x800] = 0xe8;
    let rel = ((BASE + 0x100) as i64 - (call + 5) as i64) as i32;
    code[0x801..0x805].copy_from_slice(&rel.to_le_bytes());

    let mut data = vec![0u8; 0x100];
    data[..TEXT_RENDER3_STRING.len()].copy_from_slice(TEXT_RENDER3_STRING);
    let ranges = [
        ScanRange::new(BASE, code, true).unwrap(),
        ScanRange::new(data_base, data, false).unwrap(),
    ];
    let found = discover_text_render(&ranges).unwrap();
    assert_eq!(found.address, BASE + 0x110 + tail.len());
    assert_eq!(
        found.config.hook_param(found.address).unwrap().offset,
        Register::Eax.reg_offset()
    );
}

#[test]
fn kagparser_discovery_resolves_string_reference_and_enclosing_function() {
    let base = 0x1000_0000usize;
    let reference_offset = 0x24usize;
    let function_offset = 0x20usize;
    let data_base = base + 0x100;
    let mut text = vec![0x90u8; 0x100];
    text[function_offset - 4..function_offset].copy_from_slice(&[0xcc; 4]);
    text[reference_offset..reference_offset + 4].copy_from_slice(&(data_base as u32).to_le_bytes());
    let mut data = vec![0u8; KAGPARSER_TJS_STRING.len() + 1];
    data[..KAGPARSER_TJS_STRING.len()].copy_from_slice(KAGPARSER_TJS_STRING);
    let text = ScanRange::new(base, text, true).unwrap();
    let data = ScanRange::new(data_base, data, false).unwrap();
    let found = discover_kagparser("ExtKAGParser.dll", &[text, data]).unwrap();
    assert_eq!(found.address, base + function_offset);
    assert_eq!(found.config.name, "ExtKAGParser.dll");
    let hp = found.config.hook_param(found.address).unwrap();
    assert_eq!(hp.offset, 8);
    assert_eq!(hp.flags, HookType::CODEC_UTF16 | HookType::USING_STRING);
    assert!(hp.filter_fun.is_some());
}

#[test]
fn kagparser_discovery_rejects_other_modules() {
    let range = ScanRange::new(BASE, KAGPARSER_TJS_STRING.to_vec(), true).unwrap();
    assert!(discover_kagparser("other.dll", &[range]).is_none());
}

#[test]
fn iat_call_finds_nth_ff15_with_matching_slot() {
    let mut r = range(BASE, 0x1000);

    poke(&mut r, BASE + 0x800, &(FUN as u32).to_le_bytes());
    poke(&mut r, BASE + 0x100, &[0xFF, 0x15]);
    poke(&mut r, BASE + 0x102, &((BASE + 0x800) as u32).to_le_bytes());

    poke(&mut r, BASE + 0x200, &[0xFF, 0x15]);
    poke(&mut r, BASE + 0x202, &((BASE + 0x800) as u32).to_le_bytes());

    let reader = |a: usize| {
        if a == BASE + 0x800 {
            Some(FUN as u32)
        } else {
            None
        }
    };
    assert_eq!(find_iat_call_site(&r, FUN, 1, &reader), Some(BASE + 0x100));
    assert_eq!(find_iat_call_site(&r, FUN, 2, &reader), Some(BASE + 0x200));
    assert_eq!(find_iat_call_site(&r, FUN, 3, &reader), None);
}

#[test]
fn iat_call_ignores_foreign_slot_contents() {
    let mut r = range(BASE, 0x400);
    poke(&mut r, BASE + 0x300, &(0xDEAD_BEEFu32).to_le_bytes());
    poke(&mut r, BASE + 0x100, &[0xFF, 0x15]);
    poke(&mut r, BASE + 0x102, &((BASE + 0x300) as u32).to_le_bytes());
    assert_eq!(find_iat_call_site(&r, FUN, 1, &|_| None), None);
}

#[test]
fn iat_call_accepts_a_slot_in_a_different_image_section() {
    let mut r = range(BASE, 0x400);
    let data_slot = BASE + 0x5000;
    poke(&mut r, BASE + 0x100, &[0xFF, 0x15]);
    poke(&mut r, BASE + 0x102, &(data_slot as u32).to_le_bytes());
    let reader = |address: usize| (address == data_slot).then_some(FUN as u32);
    assert_eq!(find_iat_call_site(&r, FUN, 1, &reader), Some(BASE + 0x100));
}

#[test]
fn iat_call_skips_unreadable_slot_before_real_call_site() {
    let mut r = range(BASE, 0x400);
    let real_slot = BASE + 0x300;
    let bogus_slot = 0xDEAD_BEEFusize;

    poke(&mut r, BASE + 0x100, &[0xFF, 0x15]);
    poke(&mut r, BASE + 0x102, &(bogus_slot as u32).to_le_bytes());

    poke(&mut r, BASE + 0x200, &[0xFF, 0x15]);
    poke(&mut r, BASE + 0x202, &(real_slot as u32).to_le_bytes());

    let reader = |address: usize| (address == real_slot).then_some(FUN as u32);
    assert_eq!(find_iat_call_site(&r, FUN, 1, &reader), Some(BASE + 0x200));
}

#[test]
fn iat_call_ignores_slot_below_module_base() {
    let module_base = BASE + 0x1000;
    let mut r = range(BASE, 0x400).with_module_base("game.exe", module_base);
    let below_base_slot = BASE + 0x300;

    poke(&mut r, BASE + 0x100, &[0xFF, 0x15]);
    poke(
        &mut r,
        BASE + 0x102,
        &(below_base_slot as u32).to_le_bytes(),
    );

    let reader = |address: usize| (address == below_base_slot).then_some(FUN as u32);
    assert_eq!(find_iat_call_site(&r, FUN, 1, &reader), None);
}

#[test]
fn prologue_walk_and_kirikiri1_shape() {
    let mut r = range(BASE, 0x2000);

    poke(&mut r, BASE + 0x400, &KIRIKIRI1_PROLOGUE);
    poke(&mut r, BASE + 0x900, &(FUN as u32).to_le_bytes());
    poke(&mut r, BASE + 0x500, &[0xFF, 0x15]);
    poke(&mut r, BASE + 0x502, &((BASE + 0x900) as u32).to_le_bytes());
    let reader = |a: usize| (a == BASE + 0x900).then_some(FUN as u32);
    let found = discover_kirikiri1(&r, FUN, &reader).unwrap();
    assert_eq!(found.address, BASE + 0x400);
    assert_eq!(found.config.name, "KiriKiri1");
    let hp = found.config.hook_param(found.address).unwrap();
    assert_eq!(
        hp.flags,
        HookType::CODEC_UTF16
            | HookType::DATA_INDIRECT
            | HookType::USING_SPLIT
            | HookType::SPLIT_INDIRECT
    );
    assert_eq!(hp.index, 0x14);
}

#[test]
fn kirikiri2_forward_xref_second_call_wins() {
    let mut r = range(BASE, 0x20000);

    poke(&mut r, BASE + 0x1000, &KIRIKIRI2_PROLOGUE);
    poke(&mut r, BASE + 0x1900, &(FUN as u32).to_le_bytes());
    poke(&mut r, BASE + 0x1200, &[0xFF, 0x15]);
    poke(
        &mut r,
        BASE + 0x1202,
        &((BASE + 0x1900) as u32).to_le_bytes(),
    );
    poke(&mut r, BASE + 0x1400, &[0xFF, 0x15]);
    poke(
        &mut r,
        BASE + 0x1402,
        &((BASE + 0x1900) as u32).to_le_bytes(),
    );

    let a = BASE + 0x1000 + 0x6000 + 0x10;
    let b = BASE + 0x1000 + 0x7000 + 0x20;

    let rel_a = (0x1000i64 - 0x7010i64 - 5i64) as i32;
    let rel_b = (0x1000i64 - 0x8020i64 - 5i64) as i32;
    poke(&mut r, a, &[0xE8]);
    poke(&mut r, a + 1, &rel_a.to_le_bytes());
    poke(&mut r, b, &[0xE8]);
    poke(&mut r, b + 1, &rel_b.to_le_bytes());
    let reader = |a: usize| (a == BASE + 0x1900).then_some(FUN as u32);
    let found = discover_kirikiri2(&r, FUN, &reader).unwrap();
    assert_eq!(found.address, b + 0x14);
    assert_eq!(found.config.name, "KiriKiri2");
    let hp = found.config.hook_param(found.address).unwrap();
    assert_eq!(
        hp.flags,
        HookType::CODEC_UTF16
            | HookType::NO_CONTEXT
            | HookType::USING_SPLIT
            | HookType::DATA_INDIRECT
    );
    assert_eq!(hp.index, -0x2);
}

#[test]
fn discover_embed_krkr2_matches_signature_and_config() {
    let pattern = BytePattern::parse(EMBED_KRKR2_BYTES).unwrap();
    let mut image = vec![0x90; 0x100];
    image[0x40..0x40 + pattern.len()].copy_from_slice(pattern.bytes());
    let range = ScanRange::new(BASE, image, true).unwrap();
    let evidence = ScanEvidence::new(Architecture::X86, vec![range]);

    let found = discover_embed_krkr2(&evidence);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].address, BASE + 0x40);
    assert_eq!(found[0].config.name, "EmbedKrkr2");

    let hp = found[0].config.hook_param(found[0].address).unwrap();
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn wide_nul(text: &str) -> Vec<u16> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    units
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn utf16_bytes_from_units(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity((units.len() + 1) * 2);
    for &unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn utf16_bytes_from_str(text: &str) -> Vec<u8> {
    utf16_bytes_from_units(&text.encode_utf16().collect::<Vec<u16>>())
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn set_esi(context: &mut crate::context::HookContext, value: usize) {
    #[cfg(target_arch = "x86")]
    {
        context.esi = value;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rsi = value;
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn stack_context(slot: usize, ptr: usize) -> ([usize; 4], crate::context::HookContext) {
    let mut slots = [0usize; 4];
    slots[slot] = ptr;
    let context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    (slots, context)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn krkr2wcs_embed_callback_writes_plain_translation() {
    let mut original = wide_nul("ほんやくぶんだよ");
    let ptr = original.as_mut_ptr() as usize;
    let (mut slots, mut context) = stack_context(1, ptr);
    context.stack = slots.as_mut_ptr();

    let translated = utf16_bytes_from_str("번역문");
    let write = krkr2wcs_embed_callback(&HookConfig::krkr2wcs(1, false), &context, &translated)
        .expect("embed result");
    assert_eq!(
        write.ops,
        vec![EmbedOp::InPlace {
            address: ptr,
            bytes: utf16_bytes_from_str("번역문"),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn krkr2wcs_embed_callback_reattaches_np_suffix() {
    let mut original = wide_nul("ほんやくぶんだよ[np]");
    let ptr = original.as_mut_ptr() as usize;
    let (mut slots, mut context) = stack_context(1, ptr);
    context.stack = slots.as_mut_ptr();

    let translated = utf16_bytes_from_str("번역문");
    let write = krkr2wcs_embed_callback(&HookConfig::krkr2wcs(1, false), &context, &translated)
        .expect("embed result");
    let mut expected: Vec<u16> = "번역문".encode_utf16().collect();
    expected.extend("[np]".encode_utf16());
    assert_eq!(
        write.ops,
        vec![EmbedOp::InPlace {
            address: ptr,
            bytes: utf16_bytes_from_units(&expected),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn krkr2wcs_embed_callback_reattaches_r_suffix() {
    let mut original = wide_nul("ほんやくぶんだよ[r]");
    let ptr = original.as_mut_ptr() as usize;
    let (mut slots, mut context) = stack_context(1, ptr);
    context.stack = slots.as_mut_ptr();

    let translated = utf16_bytes_from_str("번역문");
    let write = krkr2wcs_embed_callback(&HookConfig::krkr2wcs(1, false), &context, &translated)
        .expect("embed result");
    let mut expected: Vec<u16> = "번역문".encode_utf16().collect();
    expected.extend("[r]".encode_utf16());
    assert_eq!(
        write.ops,
        vec![EmbedOp::InPlace {
            address: ptr,
            bytes: utf16_bytes_from_units(&expected),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn krkr2wcs_embed_callback_skips_at_prefixed_original() {
    let mut original = wide_nul("@voice name='a' word='b'");
    let ptr = original.as_mut_ptr() as usize;
    let (mut slots, mut context) = stack_context(1, ptr);
    context.stack = slots.as_mut_ptr();

    let translated = utf16_bytes_from_str("번역문");
    assert!(
        krkr2wcs_embed_callback(&HookConfig::krkr2wcs(1, false), &context, &translated).is_none()
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn krkr2_text_fun_and_embed_callback_pair() {
    {
        let mut esi_buf = wide_nul("[x]ほんぶんをながくする[plc]");
        let esi_ptr = esi_buf.as_mut_ptr() as usize;
        let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
        set_esi(&mut context, esi_ptr);

        let mut out = FilterBuffer::new();
        let mut split = None;
        krkr2_text_fun(&context, &HookParam::default(), &mut out, &mut split);
        assert_eq!(
            String::from_utf16_lossy(&out.as_utf16()),
            "ほんぶんをながくする"
        );

        let translated = utf16_bytes_from_str("「번역」");
        let write = krkr2_embed_callback(&HookConfig::embed_krkr2(), &context, &translated)
            .expect("embed result");
        let mut expected: Vec<u16> = "[「]".encode_utf16().collect();
        expected.extend("번역".encode_utf16());
        expected.extend("[」]".encode_utf16());
        expected.extend("[plc]".encode_utf16());
        assert_eq!(
            write.ops,
            vec![EmbedOp::InPlace {
                address: esi_ptr,
                bytes: utf16_bytes_from_units(&expected),
            }]
        );
    }

    {
        let mut esi_buf = wide_nul("[「]てすともじ[」][plc]");
        let esi_ptr = esi_buf.as_mut_ptr() as usize;
        let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
        set_esi(&mut context, esi_ptr);

        let mut out = FilterBuffer::new();
        let mut split = None;
        krkr2_text_fun(&context, &HookParam::default(), &mut out, &mut split);
        assert_eq!(String::from_utf16_lossy(&out.as_utf16()), "「てすともじ」");

        let translated = utf16_bytes_from_str("번역문");
        let write = krkr2_embed_callback(&HookConfig::embed_krkr2(), &context, &translated)
            .expect("embed result");
        let mut expected: Vec<u16> = "[x]".encode_utf16().collect();
        expected.extend("번역문".encode_utf16());
        expected.extend("[plc]".encode_utf16());
        assert_eq!(
            write.ops,
            vec![EmbedOp::InPlace {
                address: esi_ptr,
                bytes: utf16_bytes_from_units(&expected),
            }]
        );
    }

    let mut match_buf = wide_nul("[x]てすともじ[waitsd layer=&CHAR6][plc]");
    let match_ptr = match_buf.as_mut_ptr() as usize;
    let mut match_context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    set_esi(&mut match_context, match_ptr);
    {
        let mut out = FilterBuffer::new();
        let mut split = None;
        krkr2_text_fun(&match_context, &HookParam::default(), &mut out, &mut split);
        assert_eq!(String::from_utf16_lossy(&out.as_utf16()), "てすともじ");

        let translated = utf16_bytes_from_str("번역문");
        let write = krkr2_embed_callback(&HookConfig::embed_krkr2(), &match_context, &translated)
            .expect("embed result");
        let mut expected: Vec<u16> = "번역문".encode_utf16().collect();
        expected.extend("[plc]".encode_utf16());
        expected.extend("[waitsd layer=&CHAR6]".encode_utf16());
        assert_eq!(
            write.ops,
            vec![EmbedOp::InPlace {
                address: match_ptr,
                bytes: utf16_bytes_from_units(&expected),
            }]
        );
    }

    {
        let mut fail_buf = wide_nul("hello[plc]");
        let mut fail_context: crate::context::HookContext = unsafe { std::mem::zeroed() };
        set_esi(&mut fail_context, fail_buf.as_mut_ptr() as usize);
        let mut fail_out = FilterBuffer::new();
        let mut split = None;
        krkr2_text_fun(
            &fail_context,
            &HookParam::default(),
            &mut fail_out,
            &mut split,
        );
        assert!(fail_out.is_empty());

        let translated = utf16_bytes_from_str("번역문");
        let write = krkr2_embed_callback(&HookConfig::embed_krkr2(), &match_context, &translated)
            .expect("embed result");
        let mut expected: Vec<u16> = "번역문".encode_utf16().collect();
        expected.extend("[plc]".encode_utf16());
        expected.extend("[waitsd layer=&CHAR6]".encode_utf16());
        assert_eq!(
            write.ops,
            vec![EmbedOp::InPlace {
                address: match_ptr,
                bytes: utf16_bytes_from_units(&expected),
            }]
        );
    }
}

fn layer_ex_draw_fixture(check: &[u8; 18]) -> Vec<ScanRange> {
    let base = 0x1000_0000usize;
    let data_base = base + 0x100;
    let hook = 0x1000_0040u32;
    let mut text = vec![0x90u8; 0x100];
    text[0x20..0x38].copy_from_slice(&[0; 0x18]);
    text[0x20..0x20 + check.len()].copy_from_slice(check);
    text[0x21..0x25].copy_from_slice(&hook.to_le_bytes());
    text[0x26..0x2a].copy_from_slice(&(data_base as u32).to_le_bytes());
    let mut data = Vec::new();
    for unit in LAYER_EX_DRAW_TJS_STRING.encode_utf16().chain([0]) {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    data.push(0);
    vec![
        ScanRange::new(base, text, true).unwrap(),
        ScanRange::new(data_base, data, false).unwrap(),
    ]
}

const LAYER_EX_DRAW_BYTES: [u8; 18] = [
    0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0, 0x8b, 0x4d, 0x08, 0xe8, 1, 2, 3, 4,
];

#[test]
fn layer_ex_draw_discovery_reads_hook_address_from_push_operand() {
    let ranges = layer_ex_draw_fixture(&LAYER_EX_DRAW_BYTES);
    let found = discover_layer_ex_draw(&ranges).unwrap();
    assert_eq!(found.address, 0x1000_0040);
    assert_eq!(found.config.name, "measureStringInternal");
    let hp = found.config.hook_param(found.address).unwrap();
    assert_eq!(hp.offset, 12);
    assert_eq!(hp.flags, HookType::CODEC_UTF16 | HookType::USING_STRING);
    assert!(hp.filter_fun.is_none());
}

#[test]
fn layer_ex_draw_discovery_rejects_non_matching_bytes() {
    let mut bytes = LAYER_EX_DRAW_BYTES;
    bytes[10] = 0x8a;
    assert!(discover_layer_ex_draw(&layer_ex_draw_fixture(&bytes)).is_none());
    let text = ScanRange::new(BASE, vec![0x90; 0x40], true).unwrap();
    assert!(discover_layer_ex_draw(&[text]).is_none());
}

#[test]
fn text_hooks_run_layer_ex_draw_only_when_others_fail() {
    use std::cell::RefCell;
    let run = |text: bool, kag: bool, layer: bool| {
        let calls = RefCell::new(Vec::new());
        let ok = attach_text_hooks(
            || {
                calls.borrow_mut().push("text");
                text
            },
            || {
                calls.borrow_mut().push("kag");
                kag
            },
            || {
                calls.borrow_mut().push("layer");
                layer
            },
        );
        (ok, calls.into_inner())
    };
    assert_eq!(run(true, false, true), (true, vec!["text", "kag"]));
    assert_eq!(run(false, true, true), (true, vec!["text", "kag"]));
    assert_eq!(
        run(false, false, true),
        (true, vec!["text", "kag", "layer"])
    );
    assert_eq!(
        run(false, false, false),
        (false, vec!["text", "kag", "layer"])
    );
}
