use super::*;
use crate::embed::HookFontType;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use std::sync::Mutex;

#[test]
fn detect_matches_bmp_pak_and_dsetup_dll() {
    let adapter = DebonosuAdapter;
    let input_match = DetectionEvidence::new(Architecture::X86, vec!["bmp.pak", "dsetup.dll"]);
    assert_eq!(adapter.detect(&input_match), DetectionResult::Match);

    let input_en = DetectionEvidence::new(Architecture::X86, vec!["EN/bmp.pak", "dsetup.dll"]);
    assert_eq!(adapter.detect(&input_en), DetectionResult::Match);

    let input_missing_dll = DetectionEvidence::new(Architecture::X86, vec!["bmp.pak"]);
    assert_eq!(adapter.detect(&input_missing_dll), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["bmp.pak", "dsetup.dll"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_the_current_name_prologue() {
    let adapter = DebonosuAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90; 0x10];
    let sig = [
        0x55, 0x8B, 0xEC, 0x81, 0xEC, 0x2C, 0x08, 0x00, 0x00, 0x8B, 0x45, 0x08, 0x53, 0x56, 0x8B,
        0xF1, 0x85, 0xC0, 0x8D, 0x4D, 0xF0, 0x0F, 0x45, 0xC8, 0x57,
    ];
    assert_eq!(sig.len(), 25, "the current checkout's 25-byte prologue");
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    let name: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "DebonosuName")
        .collect();
    assert_eq!(name.len(), 1);
    assert_eq!(name[0].address, base + off);
    let hp = name[0].config.hook_param(name[0].address).unwrap();
    assert_eq!(hp.offset, -12);
    assert!(hp.flags.contains(HookType::USING_SPLIT));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.flags.contains(HookType::EMBED_AFTER_NEW));
    assert_eq!(hp.split, 0, "hp.split stays zero-initialized like the C++");
}

#[test]
fn debonosu2_resolves_through_push_address_then_int3_boundary() {
    let adapter = DebonosuAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90; 0x800];

    code[0x2f8..0x300].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc]);

    code[0x400..0x400 + 12].copy_from_slice(b"D3DFont::Dra");

    let str_addr = (base + 0x400) as u32;
    code[0x500] = 0x68;
    code[0x501..0x505].copy_from_slice(&str_addr.to_le_bytes());

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let d2: Vec<_> = res
        .candidates()
        .iter()
        .filter(|c| c.config.name == "Debonosu2")
        .collect();
    assert_eq!(d2.len(), 1);
    assert_eq!(d2[0].address, base + 0x300);
    let hp = d2[0].config.hook_param(d2[0].address).unwrap();
    assert_eq!(hp.offset, 20);
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
}

#[test]
fn debonosu2_falls_back_to_the_byte_sequence_without_the_marker() {
    let adapter = DebonosuAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90; 0x800];
    code[0x2f8..0x300].copy_from_slice(&[0xcc; 8]);

    let sig = crate::discovery::BytePattern::must_parse(DEBONOSU2_FALLBACK_SIG)
        .bytes()
        .to_vec();
    code[0x520..0x520 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let d2: Vec<_> = res
        .candidates()
        .iter()
        .filter(|c| c.config.name == "Debonosu2")
        .collect();
    assert_eq!(d2.len(), 1);
    assert_eq!(d2[0].address, base + 0x300);
}

#[test]
fn debox_hooks_each_dispatch_site_plus_six() {
    let adapter = DebonosuAdapter;
    let base = 0x00400000usize;
    let lua_tolstring = 0x7ff8_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, lua_tolstring);
    let mut code = vec![0x41; 0x800];

    code[0x200..0x206].copy_from_slice(&[
        0xff,
        0x15,
        slot_bytes(slot)[0],
        slot_bytes(slot)[1],
        slot_bytes(slot)[2],
        slot_bytes(slot)[3],
    ]);

    code[0x240..0x246].copy_from_slice(&[
        0x8b,
        0x06,
        slot_bytes(slot)[0],
        slot_bytes(slot)[1],
        slot_bytes(slot)[2],
        slot_bytes(slot)[3],
    ]);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = adapter.discover_debox(&input, Some(lua_tolstring));
    let db: Vec<_> = res
        .candidates()
        .iter()
        .filter(|c| c.config.name == "debonosu")
        .collect();
    assert_eq!(db.len(), 2);
    let addrs: Vec<usize> = db.iter().map(|c| c.address).collect();
    assert!(addrs.contains(&(base + 0x206)));
    assert!(addrs.contains(&(base + 0x246)));
    let hp = db[0].config.hook_param(db[0].address).unwrap();
    assert_eq!(hp.offset, -8);
}

fn slot_bytes(slot: usize) -> [u8; 4] {
    (slot as u32).to_le_bytes()
}

#[test]
fn debox_filter_drops_ascii_and_collapses_ruby() {
    let mut ascii = FilterBuffer::from_bytes(b"plain");
    debox_filter(&mut ascii, &HookParam::default());
    assert!(ascii.as_bytes().is_empty());

    let mut sjis = FilterBuffer::from_bytes(b"\x82\xa0{x/y}\x82\xa0");
    debox_filter(&mut sjis, &HookParam::default());
    assert_eq!(sjis.as_bytes(), b"\x82\xa0x\x82\xa0");
}

#[test]
fn debonosu_ruby_filter_collapses_ruby_markup() {
    let mut buf = FilterBuffer::from_bytes(b"a{b/c}d");
    debonosu_ruby_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"abd");
}

#[test]
fn scenario_config_matches_original_flags() {
    let config = HookConfig::scenario();
    assert_eq!(config.name, "Debonosu");
    assert!(config.hook_type.contains(HookType::USING_STRING));
    assert!(config.hook_type.contains(HookType::NO_CONTEXT));
    assert!(config.hook_type.contains(HookType::USING_SPLIT));
    assert!(config.hook_type.contains(HookType::FIXING_SPLIT));
    assert!(config.hook_type.contains(HookType::EMBED_ABLE));
    assert!(config.hook_type.contains(HookType::EMBED_DYNA_SJIS));
    assert!(config.text_fun.is_some());
    assert!(config.filter.is_some());
    assert!(config.embed_fun().is_some());
    assert_eq!(
        config.embed_hook_font(),
        HookFontType::F_MULTIBYTE_TO_WIDE_CHAR | HookFontType::F_GET_TEXT_EXTENT_POINT32_A
    );
}

fn ctx_with_stack(stack: *mut usize) -> HookContext {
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
            stack,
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
            stack,
            xmm: [crate::context::XmmRegister { lo: 0, hi: 0 }; 8],
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        HookContext {
            instruction_pointer: 0,
            stack,
        }
    }
}

static DEBONOSU_TYPE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn reset_debonosu_type() {
    DEBONOSU_TYPE.store(0, Ordering::SeqCst);
}

#[test]
fn text_fun_detects_old_type_from_add_esp_retaddr() {
    let _guard = DEBONOSU_TYPE_TEST_LOCK.lock().unwrap();
    reset_debonosu_type();

    let retaddr_bytes: [u8; 2] = [0x83, 0xc4];
    let retaddr = retaddr_bytes.as_ptr() as usize;
    let text = b"old debonosu text\0";

    let mut stack = [retaddr, text.as_ptr() as usize];
    let context = ctx_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    debonosu_scenario_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(DEBONOSU_TYPE.load(Ordering::SeqCst), DEBONOSU_TYPE_OLD);
    assert_eq!(buffer.as_bytes(), b"old debonosu text");
    assert_eq!(split, Some(crate::engine::pipeline::FIXED_SPLIT_VALUE));

    reset_debonosu_type();
}

#[test]
fn text_fun_detects_new_type_when_retaddr_bytes_do_not_match() {
    let _guard = DEBONOSU_TYPE_TEST_LOCK.lock().unwrap();
    reset_debonosu_type();

    let retaddr_bytes: [u8; 2] = [0x90, 0x90];
    let retaddr = retaddr_bytes.as_ptr() as usize;

    let mut stack = [retaddr, 0usize];
    let context = ctx_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    debonosu_scenario_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(DEBONOSU_TYPE.load(Ordering::SeqCst), DEBONOSU_TYPE_NEW);
    assert_eq!(split, Some(crate::engine::pipeline::FIXED_SPLIT_VALUE));

    reset_debonosu_type();
}

#[test]
fn text_fun_keeps_type_fixed_after_first_call() {
    let _guard = DEBONOSU_TYPE_TEST_LOCK.lock().unwrap();
    reset_debonosu_type();

    let old_retaddr_bytes: [u8; 2] = [0x83, 0xc4];
    let old_retaddr = old_retaddr_bytes.as_ptr() as usize;
    let text_a = b"first text\0";

    let mut stack_a = [old_retaddr, text_a.as_ptr() as usize];
    let context_a = ctx_with_stack(stack_a.as_mut_ptr());
    let mut buffer_a = FilterBuffer::default();
    let mut split_a = None;
    debonosu_scenario_text_fun(
        &context_a,
        &HookParam::default(),
        &mut buffer_a,
        &mut split_a,
    );

    assert_eq!(DEBONOSU_TYPE.load(Ordering::SeqCst), DEBONOSU_TYPE_OLD);
    assert_eq!(buffer_a.as_bytes(), b"first text");

    let new_retaddr_bytes: [u8; 2] = [0x00, 0x00];
    let new_retaddr = new_retaddr_bytes.as_ptr() as usize;
    let text_b = b"second text\0";

    let mut stack_b = [new_retaddr, text_b.as_ptr() as usize];
    let context_b = ctx_with_stack(stack_b.as_mut_ptr());
    let mut buffer_b = FilterBuffer::default();
    let mut split_b = None;
    debonosu_scenario_text_fun(
        &context_b,
        &HookParam::default(),
        &mut buffer_b,
        &mut split_b,
    );

    assert_eq!(DEBONOSU_TYPE.load(Ordering::SeqCst), DEBONOSU_TYPE_OLD);
    assert_eq!(buffer_b.as_bytes(), b"second text");

    reset_debonosu_type();
}

#[test]
fn embed_callback_targets_stack_slot_or_ecx_by_type() {
    let _guard = DEBONOSU_TYPE_TEST_LOCK.lock().unwrap();
    reset_debonosu_type();

    let config = HookConfig::scenario();
    let mut stack = [0usize; 4];
    let context = ctx_with_stack(stack.as_mut_ptr());

    assert!(debonosu_scenario_embed_callback(&config, &context, b"hi\0").is_none());

    DEBONOSU_TYPE.store(DEBONOSU_TYPE_OLD, Ordering::SeqCst);
    let write_old = debonosu_scenario_embed_callback(&config, &context, b"hi\0").unwrap();
    match &write_old.ops[..] {
        [
            EmbedOp::PointerToMemory {
                slot_address,
                buffer,
            },
        ] => {
            assert_eq!(*slot_address, context.stack_slot_address(1).unwrap());
            assert_eq!(buffer.as_slice(), b"hi\0");
        }
        other => panic!("unexpected ops: {other:?}"),
    }

    DEBONOSU_TYPE.store(DEBONOSU_TYPE_NEW, Ordering::SeqCst);
    let write_new = debonosu_scenario_embed_callback(&config, &context, b"hi\0").unwrap();
    match &write_new.ops[..] {
        [EmbedOp::PointerToRegister { register, buffer }] => {
            assert_eq!(*register, Register::Ecx);
            assert_eq!(buffer.as_slice(), b"hi\0");
        }
        other => panic!("unexpected ops: {other:?}"),
    }

    reset_debonosu_type();
}

#[cfg(target_arch = "x86")]
#[test]
fn text_fun_reads_from_eax_for_new_type() {
    let _guard = DEBONOSU_TYPE_TEST_LOCK.lock().unwrap();
    reset_debonosu_type();

    let retaddr_bytes: [u8; 2] = [0x90, 0x90];
    let retaddr = retaddr_bytes.as_ptr() as usize;
    let text = b"eax text\0";

    let mut stack = [retaddr, 0usize];
    let mut context = ctx_with_stack(stack.as_mut_ptr());
    context.eax = text.as_ptr() as usize;

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    debonosu_scenario_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(DEBONOSU_TYPE.load(Ordering::SeqCst), DEBONOSU_TYPE_NEW);
    assert_eq!(buffer.as_bytes(), b"eax text");

    reset_debonosu_type();
}
