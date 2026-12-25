use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_paz() {
    let adapter = MinoriAdapter;
    let input_paz = DetectionEvidence::new(Architecture::X86, vec!["data.paz"]);
    assert_eq!(adapter.detect(&input_paz), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["data.bin"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["data.paz"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_minori1_signature() {
    let adapter = MinoriAdapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0x84, 0xC0, 0x0F, 0x85, 0x11, 0x22, 0x33, 0x44, 0x68, 0x55, 0x66, 0x77, 0x88, 0x33, 0xFF,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);

    assert_eq!(candidates[0].config.name, "Minori1");
    assert_eq!(candidates[0].address, 0x00400000 + off);

    assert_eq!(candidates[1].config.name, "Minori1eng");
    assert_eq!(candidates[1].address, 0x00400000 + off + 8);
}

#[test]
fn minori2_hooks_the_cmp_byte_ptr_eax_probe() {
    let adapter = MinoriAdapter;
    let mut code = vec![0x90; 0x10];
    let sig = [
        0x80, 0x38, 0x00, 0x0F, 0x84, 0x11, 0x22, 0x33, 0x44, 0xB8, 0x20, 0x03, 0x00, 0x00, 0x89,
        0x44, 0x24, 0x10, 0x89, 0x44, 0x24, 0x14, 0x8B, 0x47, 0x20,
    ];
    assert_eq!(sig.len(), 25);
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let m2: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "Minori2")
        .collect();
    assert_eq!(m2.len(), 1);
    assert_eq!(m2[0].address, 0x00400000 + off);
    let hp = m2[0].config.hook_param(m2[0].address).unwrap();
    assert_eq!(hp.offset, -8);
    assert!(hp.filter_fun.is_some());
}

#[test]
fn scenario_hook_classifies_near_calls_and_hooks_the_function() {
    let adapter = MinoriAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x2000];

    code[0x10fc..0x1100].copy_from_slice(&[0xcc; 4]);
    let fn_addr = base + 0x1100;

    let probe_off = 0x1150;
    code[probe_off..probe_off + 7].copy_from_slice(&[0x8b, 0xc6, 0x57, 0x03, 0xcb, 0x51, 0x50]);

    let name_call = 0x1400;
    let rel = (fn_addr as i64 - (base as i64 + name_call as i64 + 5)) as i32;
    code[name_call] = 0xe8;
    code[name_call + 1..name_call + 5].copy_from_slice(&rel.to_le_bytes());
    code[name_call + 5..name_call + 9].copy_from_slice(&0x56184d8bu32.to_le_bytes());

    let noise_call = 0x1500;
    let rel = (fn_addr as i64 - (base as i64 + noise_call as i64 + 5)) as i32;
    code[noise_call] = 0xe8;
    code[noise_call + 1..noise_call + 5].copy_from_slice(&rel.to_le_bytes());
    code[noise_call + 5..noise_call + 9].copy_from_slice(&0x12345678u32.to_le_bytes());

    let range = ScanRange::new(base, code, true).expect("range");
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let embed: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "EmbedMinori")
        .collect();
    assert_eq!(embed.len(), 1);
    assert_eq!(embed[0].address, fn_addr);
    let hp = embed[0].config.hook_param(fn_addr).unwrap();
    assert!(hp.flags.contains(HookType::EMBED_DYNA_SJIS));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.text_fun.is_some());
    assert!(embed[0].config.embed_fun().is_some());
}

#[test]
fn trim_minori_line_strips_markers_and_escapes() {
    assert_eq!(trim_minori_line(b"#\\ntext\\q"), (3, 7));
    assert_eq!(trim_minori_line(b"@plain"), (1, 6));
    assert_eq!(trim_minori_line(b"untouched"), (0, 9));
}

#[test]
fn minori_embed_preserves_prefix_and_suffix() {
    let original = b"#\\nsource\\q";
    let rebuilt = rebuild_minori_text(original, b"translated").expect("trimmed text");
    assert_eq!(rebuilt, b"#\\ntranslated\\q");
}

#[test]
fn minori_text_union_object_uses_inline_storage_for_short_text() {
    let rebuilt = rebuild_minori_text(b"source", b"abc").expect("trimmed text");
    let object = build_text_union_object(&rebuilt, 0).expect("object");
    assert_eq!(&object[..4], b"abc\0");
    let size_offset = TEXT_UNION_SIZE_OFFSET;
    let pointer_size = std::mem::size_of::<usize>();
    let size = usize::from_ne_bytes(
        object[size_offset..size_offset + pointer_size]
            .try_into()
            .unwrap(),
    );
    let capacity_offset = text_union_capacity_offset();
    let capacity = usize::from_ne_bytes(
        object[capacity_offset..capacity_offset + pointer_size]
            .try_into()
            .unwrap(),
    );
    assert_eq!(size, 3);
    assert_eq!(capacity, 3);
}

#[test]
fn minori_text_union_object_points_to_heap_storage_for_long_text() {
    let translated = b"0123456789abcdef";
    let rebuilt = rebuild_minori_text(b"source", translated).expect("trimmed text");
    let text_pointer = 0x1234_0000usize;
    let object = build_text_union_object(&rebuilt, text_pointer).expect("object");
    let pointer_size = std::mem::size_of::<usize>();
    let text_address = usize::from_ne_bytes(object[..pointer_size].try_into().unwrap());
    assert_eq!(text_address, text_pointer);
}

#[test]
fn leaked_minori_texts_stay_readable_after_many_calls() {
    let first_text = vec![0xCDu8; 32].into_boxed_slice();
    let first_address = leak_minori_text(first_text);
    assert_ne!(first_address, 0);

    for value in 0..64u8 {
        let text = vec![value; 32].into_boxed_slice();
        assert_ne!(leak_minori_text(text), 0);
    }

    let first_bytes = unsafe { std::slice::from_raw_parts(first_address as *const u8, 32) };
    assert_eq!(first_bytes, [0xCDu8; 32]);
}

#[test]
fn minori_filters_follow_the_cpp_order_and_guards() {
    let hp = HookParam::default();

    let mut jap = FilterBuffer::from_bytes(b"a\\Nb{c}d{e}");
    minori_jap_filter(&mut jap, &hp);
    assert_eq!(jap.as_bytes(), b"abd".to_vec());

    let mut plain = FilterBuffer::from_bytes(b"a}b");
    minori_jap_filter(&mut plain, &hp);
    assert_eq!(plain.as_bytes(), b"a}b".to_vec());

    let mut eng = FilterBuffer::from_bytes(b"a\\nb\\Ic\\Pd");
    minori_eng_filter(&mut eng, &hp);
    assert_eq!(eng.as_bytes(), b"a b'c'd".to_vec());

    let mut m2 = FilterBuffer::from_bytes(b"x\\ny{z}w");
    minori2_filter(&mut m2, &hp);
    assert_eq!(m2.as_bytes(), b"x yw".to_vec());
}

#[test]
fn trim_minori_line_keeps_a_kanji_that_ends_with_the_escape_byte() {
    assert_eq!(trim_minori_line(b"#\x95\x5cA"), (1, 4));
    assert_eq!(trim_minori_line(b"\x95\x5c\\a"), (0, 2));
}

#[test]
fn minori_eng_filter_replaces_adjacent_windows_1252_punctuation() {
    let mut buffer = FilterBuffer::from_bytes(b"don\x92t \x93\xc4stop\x94");
    buffer.set_shiftjis(true);
    minori_eng_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"don't \"-stop\"");
}
