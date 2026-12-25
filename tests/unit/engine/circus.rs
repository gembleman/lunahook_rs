use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn context_with_stack(stack: *mut usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

#[test]
fn detect_matches_c1_c2_and_old_pak_sets() {
    let adapter = CircusAdapter;

    let input_c1 = DetectionEvidence::new(Architecture::X86, vec!["AdvData/DAT/NAMES.DAT"]);
    assert_eq!(adapter.detect(&input_c1), DetectionResult::Match);

    let input_c2 = DetectionEvidence::new(Architecture::X86, vec!["AdvData/GRP/Circus2.CRX"]);
    assert_eq!(adapter.detect(&input_c2), DetectionResult::Match);

    let input_old = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "Pack/Bg.pak",
            "Pack/Bustup.pak",
            "Pack/Cg.pak",
            "Pack/Movie01.pak",
            "Pack/Script.pak",
            "Pack/Sound.pak",
            "Pack/System.pak",
            "Pack/Thumbnail.pak",
        ],
    );
    assert_eq!(adapter.detect(&input_old), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["other.dat"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["AdvData/DAT/NAMES.DAT"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_dcold_name_signature() {
    let adapter = CircusAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90; 0x40];
    code.extend_from_slice(crate::discovery::BytePattern::must_parse(DCOLD_NAME_SIG).bytes());
    code.extend_from_slice(&[0x90; 0x40]);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn circus1_prefers_miyako_when_the_xref_pair_resolves() {
    let adapter = CircusAdapter;
    let base = 0x00400000usize;
    let k = base + 0x600;
    let mut bytes = vec![0x41; 0x800];

    bytes[0x10] = 0x3C;
    bytes[0x11] = 0x0A;
    bytes[0x12] = 0x90;
    bytes[0x13] = 0x55;

    bytes[0x20] = 0xE8;
    let rel = (k as isize - (base as isize + 0x20 + 5)) as u32;
    bytes[0x21..0x25].copy_from_slice(&rel.to_le_bytes());

    bytes[0x1fc..0x200].copy_from_slice(&[0xcc; 4]);
    bytes[0x200] = 0xe8;
    let rel = (k as isize - (base as isize + 0x200 + 5)) as u32;
    bytes[0x201..0x205].copy_from_slice(&rel.to_le_bytes());

    let gate = crate::discovery::BytePattern::must_parse(MIYAKO_CHECK_SIG)
        .bytes()
        .to_vec();
    bytes[0x240..0x240 + gate.len()].copy_from_slice(&gate);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();
    let circus_family: Vec<&str> = candidates
        .iter()
        .filter(|c| c.config.name == "Circus1" || c.config.name == "Circus3")
        .map(|c| c.config.name)
        .collect();
    assert_eq!(circus_family, vec!["Circus3"]);
    let c3 = candidates
        .iter()
        .find(|c| c.config.name == "Circus3")
        .unwrap();
    assert_eq!(c3.address, base + 0x200);
    assert!(c3.config.hook_type.contains(HookType::FULL_STRING));
}

#[test]
fn circus1_installs_when_miyako_fails() {
    let adapter = CircusAdapter;
    let base = 0x00400000usize;
    let k = base + 0x600;
    let mut bytes = vec![0x41; 0x800];
    bytes[0x10] = 0x3C;
    bytes[0x11] = 0x0A;
    bytes[0x12] = 0x90;
    bytes[0x13] = 0x55;
    bytes[0x20] = 0xE8;
    let rel = (k as isize - (base as isize + 0x20 + 5)) as u32;
    bytes[0x21..0x25].copy_from_slice(&rel.to_le_bytes());

    bytes[0x200] = 0xe8;
    let rel2 = (k as isize - (base as isize + 0x200 + 5)) as u32;
    bytes[0x201..0x205].copy_from_slice(&rel2.to_le_bytes());

    let range = ScanRange::new(base, bytes, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();
    let c1 = candidates
        .iter()
        .find(|c| c.config.name == "Circus1")
        .unwrap();
    assert_eq!(c1.address, k);
}

#[test]
fn insert_circus_hook2_hooks_the_first_probe_within_0x80() {
    let adapter = CircusAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    bytes[0xfc..0x100].copy_from_slice(&[0xcc; 4]);

    bytes[0x120..0x123].copy_from_slice(&[0x3C, 0x24, 0x75]);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates().to_vec();
    let h2: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "Circus" && c.config.filter.is_none())
        .collect();
    assert_eq!(h2.len(), 1);
    assert_eq!(h2[0].address, base + 0x100);
    let hp = h2[0].config.hook_param(h2[0].address).unwrap();
    assert_eq!(hp.offset, 8);
}

#[test]
fn c2_emits_both_backward_walk_hooks_with_a_glyph_slot() {
    let adapter = CircusAdapter;
    let glyph = 0x7ff8_0000usize;
    let base = 0x00400000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let slot_bytes = (slot as u32).to_le_bytes();
    let mut bytes = vec![0x41; 0x1000];

    bytes[0x20c..0x210].copy_from_slice(&[0xcc; 4]);

    let sig = crate::discovery::BytePattern::must_parse(CIRCUS_C2_SIG)
        .bytes()
        .to_vec();
    bytes[0x500..0x500 + sig.len()].copy_from_slice(&sig);

    bytes[0x400..0x404].copy_from_slice(&slot_bytes);
    bytes[0x800..0x804].copy_from_slice(&slot_bytes);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let out = adapter.discover_with_glyph_slot(
        &ScanEvidence::new(Architecture::X86, vec![header_range, range]),
        Some(glyph),
    );
    let candidates = out.candidates();
    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert!(names.contains(&"Circus2_3"));
    assert!(names.contains(&"Circus2_2"));
    let c23 = candidates
        .iter()
        .find(|c| c.config.name == "Circus2_3")
        .unwrap();
    assert_eq!(c23.address, base + 0x210);
    let hp23 = c23.config.hook_param(c23.address).unwrap();
    assert_eq!(hp23.offset, 8);
    let c22 = candidates
        .iter()
        .find(|c| c.config.name == "Circus2_2")
        .unwrap();
    assert_eq!(c22.address, base + 0x507);
    let hp22 = c22.config.hook_param(c22.address).unwrap();
    assert_eq!(hp22.offset, -32);
    assert!(hp22.flags.contains(HookType::NO_CONTEXT));
}

#[test]
fn dcold_requires_adjacent_statics_and_unlocks_setakushi() {
    let adapter = CircusAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x90; 0x800];

    let name_sig = crate::discovery::BytePattern::must_parse(DCOLD_NAME_SIG)
        .bytes()
        .to_vec();
    bytes[0x80..0x80 + name_sig.len()].copy_from_slice(&name_sig);

    let mut text_sig = crate::discovery::BytePattern::must_parse(DCOLD_TEXT_SIG)
        .bytes()
        .to_vec();
    let p1: u32 = 0x00ab_0000;
    text_sig[2..6].copy_from_slice(&p1.to_le_bytes());
    text_sig[17..21].copy_from_slice(&(p1 + 1).to_le_bytes());
    bytes[0x300..0x300 + text_sig.len()].copy_from_slice(&text_sig);

    let saka = crate::discovery::BytePattern::must_parse(DCOLD_SETAKUSHI_SIG)
        .bytes()
        .to_vec();
    bytes[0x600..0x600 + saka.len()].copy_from_slice(&saka);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();
    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert!(names.contains(&"dcold_name"));
    assert!(names.contains(&"dcold_TEXT"));
    assert!(names.contains(&"dcold_setakushi"));

    assert_eq!(
        DCOLD_TEXT_PTR.load(std::sync::atomic::Ordering::Relaxed),
        p1 as usize
    );
}

#[test]
fn dcold_text_without_adjacent_statics_skips_text_and_setakushi() {
    let adapter = CircusAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x90; 0x800];
    let name_sig = crate::discovery::BytePattern::must_parse(DCOLD_NAME_SIG)
        .bytes()
        .to_vec();
    bytes[0x80..0x80 + name_sig.len()].copy_from_slice(&name_sig);
    let mut text_sig = crate::discovery::BytePattern::must_parse(DCOLD_TEXT_SIG)
        .bytes()
        .to_vec();
    text_sig[2..6].copy_from_slice(&0x00ab_0000u32.to_le_bytes());
    text_sig[17..21].copy_from_slice(&0x00ab_5000u32.to_le_bytes());
    bytes[0x300..0x300 + text_sig.len()].copy_from_slice(&text_sig);
    let saka = crate::discovery::BytePattern::must_parse(DCOLD_SETAKUSHI_SIG)
        .bytes()
        .to_vec();
    bytes[0x600..0x600 + saka.len()].copy_from_slice(&saka);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let names: Vec<&str> = out.candidates().iter().map(|c| c.config.name).collect();
    assert!(names.contains(&"dcold_name"));
    assert!(!names.contains(&"dcold_TEXT"));
    assert!(!names.contains(&"dcold_setakushi"));
}

#[test]
fn dcold_text_rebuild_truncates_to_origin_len() {
    let bytes = dcold_text_rebuild(b"abcdef\0", 3);
    assert_eq!(bytes, b"abc\0");
}

#[test]
fn dcold_text_rebuild_keeps_short_translation() {
    let bytes = dcold_text_rebuild(b"ok\0", 100);
    assert_eq!(bytes, b"ok\0");
}

#[test]
fn insert_circus_hook2_also_emits_embed_circus_at_the_same_address() {
    let adapter = CircusAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    bytes[0xfc..0x100].copy_from_slice(&[0xcc; 4]);
    bytes[0x120..0x123].copy_from_slice(&[0x3C, 0x24, 0x75]);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates().to_vec();

    let circus = candidates
        .iter()
        .find(|c| c.config.name == "Circus" && c.config.filter.is_none())
        .expect("Circus candidate");
    let embed = candidates
        .iter()
        .find(|c| c.config.name == "EmbedCircus")
        .expect("EmbedCircus candidate");

    assert_eq!(circus.address, base + 0x100);
    assert_eq!(embed.address, circus.address);
    assert!(embed.config.hook_type.contains(HookType::EMBED_ABLE));
    assert!(embed.config.hook_type.contains(HookType::NO_CONTEXT));
    assert!(embed.config.hook_type.contains(HookType::EMBED_DYNA_SJIS));
    assert!(embed.config.text_fun.is_some());
}

#[test]
fn circus_embed_ltrim_without_at_prefix_returns_unchanged() {
    let storage = b"hello\0";
    let addr = storage.as_ptr() as usize;
    assert_eq!(circus_embed_ltrim(addr), addr);
}

#[test]
fn circus_embed_ltrim_skips_at_and_trailing_ascii_tag_up_to_null() {
    let storage = b"@AB\0";
    let addr = storage.as_ptr() as usize;
    assert_eq!(circus_embed_ltrim(addr), addr + 3);
}

#[test]
fn circus_embed_ltrim_stops_before_sjis_lead_byte_after_ascii_tag() {
    let storage = [b'@', b'K', 0x82u8, 0xA0u8, 0];
    let addr = storage.as_ptr() as usize;
    assert_eq!(circus_embed_ltrim(addr), addr + 2);
}

#[test]
fn circus_embed_ltrim_at_immediately_followed_by_sjis_skips_only_at() {
    let storage = [b'@', 0x82u8, 0xA0u8, 0];
    let addr = storage.as_ptr() as usize;
    assert_eq!(circus_embed_ltrim(addr), addr + 1);
}

#[test]
fn circus_embed_text_fun_sets_buffer_for_plain_text() {
    let text = b"hello\0";
    let mut slots = [0usize; 3];
    slots[2] = text.as_ptr() as usize;
    let context = context_with_stack(slots.as_mut_ptr());

    let mut buffer = FilterBuffer::from_bytes(b"");
    let mut split: Option<usize> = None;
    circus_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hello");
}

#[test]
fn circus_embed_text_fun_trims_at_tag_prefix_before_setting_buffer() {
    let text = b"@K\x82\xa0\x82\xa2\0";
    let mut slots = [0usize; 3];
    slots[2] = text.as_ptr() as usize;
    let context = context_with_stack(slots.as_mut_ptr());

    let mut buffer = FilterBuffer::from_bytes(b"");
    let mut split: Option<usize> = None;
    circus_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"\x82\xa0\x82\xa2");
}

#[test]
fn circus_embed_text_fun_leaves_buffer_untouched_when_trimmed_is_empty() {
    let text = b"@AB\0";
    let mut slots = [0usize; 3];
    slots[2] = text.as_ptr() as usize;
    let context = context_with_stack(slots.as_mut_ptr());

    let mut buffer = FilterBuffer::from_bytes(b"sentinel");
    let mut split: Option<usize> = None;
    circus_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"sentinel");
}

#[test]
fn circus_embed_callback_without_prefix_appends_translated_and_null() {
    let text = b"hello\0";
    let mut slots = [0usize; 3];
    slots[2] = text.as_ptr() as usize;
    let context = context_with_stack(slots.as_mut_ptr());

    let write = circus_embed_callback(&HookConfig::embed_circus(), &context, b"translated\0")
        .expect("embed result");
    let expected_slot = slots.as_ptr() as usize + 2 * std::mem::size_of::<usize>();
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"translated\0".to_vec(),
        }]
    );
}

#[test]
fn circus_embed_callback_reattaches_at_tag_prefix() {
    let text = b"@K\x82\xa0\0";
    let mut slots = [0usize; 3];
    slots[2] = text.as_ptr() as usize;
    let context = context_with_stack(slots.as_mut_ptr());

    let write = circus_embed_callback(&HookConfig::embed_circus(), &context, b"translated\0")
        .expect("embed result");
    let expected_slot = slots.as_ptr() as usize + 2 * std::mem::size_of::<usize>();
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"@Ktranslated\0".to_vec(),
        }]
    );
}

#[test]
fn circus_embed_callback_skips_when_text_pointer_is_zero() {
    let mut slots = [0usize; 3];
    slots[2] = 0;
    let context = context_with_stack(slots.as_mut_ptr());

    assert!(
        circus_embed_callback(&HookConfig::embed_circus(), &context, b"translated\0").is_none()
    );
}
