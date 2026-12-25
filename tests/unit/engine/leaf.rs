use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_pak_or_data_pck() {
    let pak = DetectionEvidence::new(Architecture::X86, vec!["Game.pak"]);
    assert_eq!(LeafAdapter.detect(&pak), DetectionResult::Match);
    let pck = DetectionEvidence::new(Architecture::X86, vec!["Data/script.pck"]);
    assert_eq!(LeafAdapter.detect(&pck), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["data.arc"]);
    assert_eq!(LeafAdapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn insert_leaf_hook_resolves_sub_eax_ebx_with_text_fun() {
    let base = 0x00400000usize;
    let mut sig = vec![0x8b, 0x90];
    sig.extend_from_slice(&[0xc0, 0x8c, 0x00, 0x00]);
    sig.extend_from_slice(&[0x8b, 0x84, 0x97]);
    sig.extend_from_slice(&[0x14, 0x08, 0x00, 0x00]);
    sig.extend_from_slice(&[
        0x8d, 0x58, 0x01, 0x8a, 0x10, 0x40, 0x84, 0xd2, 0x75, 0xf9, 0x2b, 0xc3, 0x8d, 0x58, 0x01,
    ]);
    assert_eq!(sig.len(), 28);
    let mut bytes = vec![0x90; 0x100];
    bytes[0x30..0x30 + sig.len()].copy_from_slice(&sig);
    bytes[0x30 + 0x17] = 0x2b;
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x30 + 0x17);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::USING_SPLIT));
    assert!(candidates[0].config.text_fun.is_some());
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn embed_leaf_installs_after_leaf_when_both_byte_patterns_present() {
    let base = 0x00400000usize;
    let mut sig = vec![0x8b, 0x90];
    sig.extend_from_slice(&[0xc0, 0x8c, 0x00, 0x00]);
    sig.extend_from_slice(&[0x8b, 0x84, 0x97]);
    sig.extend_from_slice(&[0x14, 0x08, 0x00, 0x00]);
    sig.extend_from_slice(&[
        0x8d, 0x58, 0x01, 0x8a, 0x10, 0x40, 0x84, 0xd2, 0x75, 0xf9, 0x2b, 0xc3, 0x8d, 0x58, 0x01,
    ]);
    let mut bytes = vec![0x90; 0x200];
    bytes[0x30..0x30 + sig.len()].copy_from_slice(&sig);
    bytes[0x30 + 0x17] = 0x2b;
    bytes[0x80..0x80 + 7].copy_from_slice(&[0x8b, 0x8c, 0x97, 0x14, 0x08, 0x00, 0x00]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x30 + 0x17);
    assert_eq!(candidates[0].config.name, "Leaf");
    assert_eq!(candidates[1].address, base + 0x80 + 7);
    assert_eq!(candidates[1].config.name, "EmbedLeaf");
    let hp = candidates[1]
        .config
        .hook_param(candidates[1].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::EMBED_DYNA_SJIS));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert_eq!(
        candidates[1].config.line_separator,
        &[b'\\' as u16, b'n' as u16]
    );
    assert!(candidates[1].config.text_fun.is_some());
}

#[test]
fn insert_leaf_hook_skips_embed_leaf_without_bytes2() {
    let base = 0x00400000usize;
    let mut sig = vec![0x8b, 0x90];
    sig.extend_from_slice(&[0xc0, 0x8c, 0x00, 0x00]);
    sig.extend_from_slice(&[0x8b, 0x84, 0x97]);
    sig.extend_from_slice(&[0x14, 0x08, 0x00, 0x00]);
    sig.extend_from_slice(&[
        0x8d, 0x58, 0x01, 0x8a, 0x10, 0x40, 0x84, 0xd2, 0x75, 0xf9, 0x2b, 0xc3, 0x8d, 0x58, 0x01,
    ]);
    let mut bytes = vec![0x90; 0x100];
    bytes[0x30..0x30 + sig.len()].copy_from_slice(&sig);
    bytes[0x30 + 0x17] = 0x2b;
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Leaf");
}

#[test]
fn active_hooks_push_esi_within_relative_window() {
    let base = 0x00400000usize;
    let sig = [
        0x56, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x83, 0xc4, 0x38, 0x5f, 0x5d, 0x5b, 0xe8, 0x00, 0x00,
        0x00, 0x00,
    ];
    let mut bytes = vec![0x90; 0x200];
    bytes[0x40..0x40 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x40);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -12);
}

#[test]
fn active_window_miss_beyond_three_mib() {
    let base = 0x00400000usize;
    let sig = [
        0x56, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x83, 0xc4, 0x38, 0x5f, 0x5d, 0x5b, 0xe8, 0x00, 0x00,
        0x00, 0x00,
    ];

    let mut bytes = vec![0x90; X64_MAX_REL_ADDR + 0x100];
    bytes[0x300000 + 0x80..0x300000 + 0x80 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(LeafAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn aquaplus1_hooks_push_ebx_with_stack_slot_two() {
    let base = 0x00400000usize;
    let sig = [
        0xcc, 0x53, 0x8b, 0x5c, 0x24, 0x0c, 0x55, 0x8b, 0x6c, 0x24, 0x0c, 0x56, 0x57, 0x8b, 0x7d,
        0x24, 0x85, 0xff,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x20..0x20 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x20 + 1);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn aquaplus2_uses_register_ebx_with_esp_split_utf8() {
    let base = 0x00400000usize;
    let sig = [
        0xc6, 0x04, 0x30, 0x00, 0x8b, 0xf2, 0x8a, 0x02, 0x42, 0x84, 0xc0, 0x75, 0xf9,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x10..0x10 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -20);
    assert_eq!(hp.split, -24);
    assert!(hp.flags.contains(HookType::USING_SPLIT));
    assert!(hp.flags.contains(HookType::CODEC_UTF8));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn aquaplus3_hooks_cmp_with_eax_register() {
    let base = 0x00400000usize;
    let mut sig = vec![0xcc, 0x80, 0x3d];
    sig.extend_from_slice(&[0xec, 0x52, 0x30, 0x00]);
    sig.extend_from_slice(&[0x00, 0x75, 0x67, 0x56, 0xba]);
    sig.extend_from_slice(&[0xe0, 0x51, 0x30, 0x00]);
    let mut bytes = vec![0x90; 0x100];
    bytes[0x18..0x18 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x18 + 1);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -8);
    assert!(hp.flags.contains(HookType::CODEC_UTF8));
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn wa2special_resolves_strict_enclosing_function() {
    let base = 0x00400000usize;
    let sig = [
        0x6a, 0x01, 0x6a, 0x28, 0x6a, 0x20, 0x6a, 0x0e, 0x6a, 0x00, 0x6a, 0x0f, 0x6a, 0x28, 0x6a,
        0x1c,
    ];
    let mut bytes = vec![0x41; 0x200];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);

    bytes[0xE0 - 4..0xE0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0xE0);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn toheartpse_resolves_enclosing_function_with_ansi_be_char() {
    let base = 0x00400000usize;
    let sig = [
        0x8b, 0x7c, 0x24, 0x24, 0x85, 0xc9, 0x75, 0x01, 0x8b, 0x0d, 0x10, 0x00, 0x00, 0x00, 0x85,
        0xc9, 0x74, 0x01, 0x81, 0xff, 0x5c, 0x81, 0x00, 0x00, 0x74, 0x01, 0x81, 0xff, 0x9f, 0x84,
        0x00, 0x00, 0x75, 0x01,
    ];
    let mut bytes = vec![0x41; 0x200];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    bytes[0xE0 - 4..0xE0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0xE0);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 20);
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
}

#[test]
fn filsnown_resolves_enclosing_function_with_ansi_be_char() {
    let base = 0x00400000usize;
    let sig = [
        0x8b, 0x45, 0x14, 0x3d, 0x40, 0x81, 0x00, 0x00, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x83,
        0xf8, 0x20, 0x0f, 0x86, 0x00, 0x00, 0x00, 0x00, 0x3d, 0xd0, 0x00, 0x00, 0x00, 0x73, 0x01,
        0xc7, 0x45, 0x01, 0x01, 0x00, 0x00, 0x00, 0x8b, 0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x89,
        0x45, 0x01, 0xeb, 0x01, 0x3d, 0x40, 0x81, 0x00, 0x00, 0x72, 0x01, 0x3d, 0xa0, 0x83, 0x00,
        0x00, 0x73, 0x01,
    ];
    let mut bytes = vec![0x41; 0x200];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    bytes[0xE0 - 4..0xE0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0xE0);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 16);
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
}

#[test]
fn aquaplus_filter_drops_markers_and_furigana() {
    let text = b"<R\x89\xd4\x8c\x91|\x82\xab\x82\xe2\x82\xb5\x82\xe1>\\n\\k\\p^>abc";
    let mut buf = FilterBuffer::from_bytes(text);
    aquaplus_filter(&mut buf, &HookParam::default());

    assert_eq!(
        buf.as_bytes(),
        &[0x89, 0xd4, 0x8c, 0x91, b' ', b'"', b'a', b'b', b'c']
    );
}

#[test]
fn leaf_filter_removes_newline_and_key_markers() {
    let mut buf = FilterBuffer::from_bytes(b"hello\\n\\k world");
    leaf_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"hello world");
    let mut none = FilterBuffer::from_bytes(b"plain text");
    leaf_filter(&mut none, &HookParam::default());
    assert_eq!(none.as_bytes(), b"plain text");
}

#[test]
fn leaf_charset_resources_and_process_selection_match_original() {
    assert!(THFONT_RESOURCE.len() > 8_000);
    assert!(KIZFONT_RESOURCE.len() > 6_000);
    assert!(SIZFONT_RESOURCE.len() > 5_000);
    assert_eq!(
        leaf_charset_kind("KIZUATO.EXE"),
        Some(LeafCharsetKind::Kizuato)
    );
    assert_eq!(
        leaf_charset_kind("C:\\sample\\sizuku.exe"),
        Some(LeafCharsetKind::Sizuku)
    );
    assert_eq!(
        leaf_charset_kind("lvns3.exe"),
        Some(LeafCharsetKind::Thfont)
    );
    assert_eq!(leaf_charset_kind("other.exe"), None);
}

#[test]
fn veryveryold_text_fun_maps_the_selected_charset() {
    let _guard = KIZUATO_TEST_LOCK.lock().unwrap();
    select_leaf_charset(LeafCharsetKind::Kizuato);
    let mut stack = [0usize; 4];
    stack[3] = 2;
    let context = ctx_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    leaf_veryveryold_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    let expected: Vec<u16> = String::from_utf8_lossy(KIZFONT_RESOURCE)
        .encode_utf16()
        .skip(2)
        .take(1)
        .collect();
    assert_eq!(buffer.as_bytes(), bytemuck_u16_bytes(&expected));
}

fn bytemuck_u16_bytes(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|unit| unit.to_le_bytes()).collect()
}

static KIZUATO_TEST_LOCK: Mutex<()> = Mutex::new(());

fn ctx_with_stack(s: *mut usize) -> HookContext {
    #[cfg(target_arch = "x86_64")]
    {
        HookContext {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rdi: 0,
            rsi: 0,
            rbp: 0,
            rsp: 0,
            rdx: 0,
            rcx: 0,
            rbx: 0,
            rax: 0,
            eflags: 0,
            stack: s,
            xmm: [crate::context::XmmRegister { lo: 0, hi: 0 }; 16],
        }
    }
    #[cfg(target_arch = "x86")]
    {
        HookContext {
            eflags: 0,
            edi: 0,
            esi: 0,
            ebp: 0,
            esp: 0,
            ebx: 0,
            edx: 0,
            ecx: 0,
            eax: 0,
            stack: s,
            xmm: [crate::context::XmmRegister { lo: 0, hi: 0 }; 8],
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        HookContext {
            instruction_pointer: 0,
            stack: s,
        }
    }
}

fn kizuato_range() -> ScanRange {
    let base = 0x00400000usize;

    let mut bytes = vec![0x90u8; 0x800];
    let sig_off = 0x400usize;
    bytes[sig_off..sig_off + 4].copy_from_slice(&[0x3c, 0xa0, 0x0f, 0x82]);
    bytes[sig_off + 4..sig_off + 8].copy_from_slice(&[0x10, 0x00, 0x00, 0x00]);
    bytes[sig_off + 8..sig_off + 12].copy_from_slice(&[0x3c, 0xe0, 0x0f, 0x83]);
    let prologue = 0x300usize;
    bytes[prologue..prologue + 6].copy_from_slice(&[0x81, 0xec, 0x00, 0x01, 0x00, 0x00]);
    ScanRange::new(base, bytes, true).unwrap()
}

#[test]
fn kizuato_resolves_the_sub_esp_prologue_below_the_signature() {
    let range = kizuato_range();
    let base = range.base;
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = LeafAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x300);
    assert_eq!(candidates[0].config.name, "kizuato");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING | HookType::NO_CONTEXT
    );
    assert!(candidates[0].config.text_fun.is_some());
}

#[test]
fn kizuato_is_no_match_without_a_nearby_sub_esp_prologue() {
    let mut bytes = vec![0x90u8; 0x2000];

    let sig_off = 0x1800usize;
    bytes[sig_off..sig_off + 12].copy_from_slice(&[
        0x3c, 0xa0, 0x0f, 0x82, 0x10, 0x00, 0x00, 0x00, 0x3c, 0xe0, 0x0f, 0x83,
    ]);
    let range = ScanRange::new(0x00400000, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(LeafAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn kizuato_text_fun_selects_the_numbered_split_line() {
    let _guard = KIZUATO_TEST_LOCK.lock().unwrap();
    *KIZUATO_LAST.lock().unwrap() = Vec::new();

    let hp = HookParam::default();

    let mut text = b"first\\ksecond\\sthird".to_vec();
    text.push(0);
    let mut stack = [0usize; 20];
    stack[13] = text.as_ptr() as usize;
    stack[16] = 1;
    let ctx = ctx_with_stack(stack.as_mut_ptr());

    let mut buf = FilterBuffer::from_bytes(b"old");
    kizuato_text_fun(&ctx, &hp, &mut buf, &mut None);
    assert_eq!(buf.as_bytes(), b"second");
}

#[test]
fn kizuato_text_fun_dedups_against_the_previous_line() {
    let _guard = KIZUATO_TEST_LOCK.lock().unwrap();
    *KIZUATO_LAST.lock().unwrap() = Vec::new();

    let hp = HookParam::default();
    let mut text = b"a\\kb\\kc".to_vec();
    text.push(0);
    let mut stack = [0usize; 20];
    stack[13] = text.as_ptr() as usize;
    stack[16] = 2;
    let ctx = ctx_with_stack(stack.as_mut_ptr());

    let mut buf = FilterBuffer::from_bytes(b"old");
    kizuato_text_fun(&ctx, &hp, &mut buf, &mut None);
    assert_eq!(buf.as_bytes(), b"c");

    let mut buf2 = FilterBuffer::from_bytes(b"untouched");
    kizuato_text_fun(&ctx, &hp, &mut buf2, &mut None);
    assert_eq!(buf2.as_bytes(), b"untouched");
}

#[test]
fn kizuato_text_fun_skips_minus_one_and_collapses_markers() {
    let _guard = KIZUATO_TEST_LOCK.lock().unwrap();
    *KIZUATO_LAST.lock().unwrap() = Vec::new();

    let hp = HookParam::default();
    let mut stack = [0usize; 20];
    stack[16] = usize::MAX;
    let ctx = ctx_with_stack(stack.as_mut_ptr());
    let mut buf = FilterBuffer::from_bytes(b"old");
    kizuato_text_fun(&ctx, &hp, &mut buf, &mut None);
    assert_eq!(buf.as_bytes(), b"old");

    let mut text = b"<R\x89\xd4\x8c\x91|\x82\xab\x82\xe1\x82\xb5\x82\xe1>\\n<cx>x\\snext".to_vec();
    text.push(0);
    let mut stack = [0usize; 20];
    stack[13] = text.as_ptr() as usize;
    stack[16] = 0;
    let ctx = ctx_with_stack(stack.as_mut_ptr());
    let mut buf = FilterBuffer::from_bytes(b"old");
    kizuato_text_fun(&ctx, &hp, &mut buf, &mut None);

    assert_eq!(buf.as_bytes(), &[0x89, 0xd4, 0x8c, 0x91, b'x', b'x']);
}

static LEAF_SAVE_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(target_arch = "x86")]
#[test]
fn leaf_special_hook_fills_shared_save_and_buffer() {
    let _guard = LEAF_SAVE_TEST_LOCK.lock().unwrap();
    let text = b"hello leaf\0";
    let ptr = text.as_ptr() as usize;
    let mut stack = [0usize; 1];
    let mut context = ctx_with_stack(stack.as_mut_ptr());
    context.ebx = ptr + 1;

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    leaf_special_hook(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"hello leaf");
    assert_eq!(split, Some(crate::engine::pipeline::FIXED_SPLIT_VALUE));
    assert_eq!(&*LEAF_SAVE.lock().unwrap(), b"hello leaf");
}

#[test]
fn leaf_embed_hook2_strips_k_marker_and_ruby_markup_from_shared_save() {
    let _guard = LEAF_SAVE_TEST_LOCK.lock().unwrap();
    *LEAF_SAVE.lock().unwrap() = b"abc\\kxyz<R\x82\xa0|\x82\xa2>tail".to_vec();

    let context = ctx_with_stack(std::ptr::null_mut());
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    leaf_embed_hook2(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"abcxyz\x82\xa0tail");
    assert_eq!(&*LEAF_SAVE.lock().unwrap(), b"abcxyz\x82\xa0tail");
}

#[test]
fn leaf_embed_hook2_leaves_text_without_markers_unchanged() {
    let _guard = LEAF_SAVE_TEST_LOCK.lock().unwrap();
    *LEAF_SAVE.lock().unwrap() = b"plain text".to_vec();

    let context = ctx_with_stack(std::ptr::null_mut());
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    leaf_embed_hook2(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"plain text");
}

#[test]
fn leaf_embed_hook2a_writes_null_terminated_ecx_buffer() {
    let context = ctx_with_stack(std::ptr::null_mut());
    let config = HookConfig::embed_leaf();

    let mut translated = b"hello".to_vec();
    translated.extend_from_slice(&[0, 0, 0]);
    let write = leaf_embed_hook2a(&config, &context, &translated).expect("embed result");

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Ecx,
            buffer: b"hello\0".to_vec(),
        }]
    );
}

#[test]
fn leaf_embed_hook2a_null_terminates_when_translated_has_no_padding() {
    let context = ctx_with_stack(std::ptr::null_mut());
    let config = HookConfig::embed_leaf();

    let write = leaf_embed_hook2a(&config, &context, b"world").expect("embed result");

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Ecx,
            buffer: b"world\0".to_vec(),
        }]
    );
}
