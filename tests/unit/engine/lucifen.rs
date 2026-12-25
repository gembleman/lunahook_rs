use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence, ExportSymbol, ScanEvidence, ScanRange};
use std::sync::Mutex;

static LUCIFEN_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn detect_matches_lpk() {
    let adapter = LucifenAdapter;
    let input_lpk = DetectionEvidence::new(Architecture::X86, vec!["data.lpk"]);
    assert_eq!(adapter.detect(&input_lpk), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["data.bin"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["data.lpk"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_full_locates_gettextextent_and_navel_embed() {
    let adapter = LucifenAdapter;
    let target_gdi = 0x77051000;
    let mut code = vec![0x90; 0x400];

    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig_navel = crate::discovery::BytePattern::must_parse(NAVEL_SIG)
        .bytes()
        .to_vec();
    code[0x100..0x100 + sig_navel.len()].copy_from_slice(&sig_navel);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol::new(
            GDI_MODULE,
            GETTEXTEXTENT_SYMBOL,
            target_gdi,
        )],
    );

    let res = adapter.discover_full(&input, Some(&exports));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);

    assert_eq!(candidates[0].config.name, "Lucifen");
    assert_eq!(candidates[0].address, target_gdi);

    assert_eq!(candidates[1].config.name, "LucifenEmbed");
    assert_eq!(candidates[1].address, 0x00400000 + 0x100);
    assert!(candidates[1].config.text_fun.is_some());
}

#[test]
fn scenario_attach_extracts_offsets_and_unlocks_choice_and_attach11() {
    let _guard = LUCIFEN_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let adapter = LucifenAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x800];

    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let mut sig = crate::discovery::BytePattern::must_parse(SCENARIO_SIG)
        .bytes()
        .to_vec();
    sig[13..17].copy_from_slice(&0xc684u32.to_le_bytes());
    sig[34..38].copy_from_slice(&0xc60fu32.to_le_bytes());
    code[0x120..0x120 + sig.len()].copy_from_slice(&sig);

    let choice = crate::discovery::BytePattern::must_parse(CHOICE_SIG)
        .bytes()
        .to_vec();
    code[0x300..0x300 + choice.len()].copy_from_slice(&choice);
    let a11 = crate::discovery::BytePattern::must_parse(ATTACH11_SIG)
        .bytes()
        .to_vec();
    code[0x400..0x400 + a11.len()].copy_from_slice(&a11);

    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();

    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert_eq!(
        names,
        vec!["EmbedLucifen", "lucifen_choice", "Embedlucifen2"]
    );
    assert_eq!(candidates[0].address, base + 0x100);

    assert_eq!(SCENARIO_OFFSET.load(Ordering::Relaxed), 0xc684);
}

#[test]
fn scenario_attach_rejects_offsets_with_high_bits_set() {
    let adapter = LucifenAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x400];
    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let mut sig = crate::discovery::BytePattern::must_parse(SCENARIO_SIG)
        .bytes()
        .to_vec();
    sig[13..17].copy_from_slice(&0x1c684u32.to_le_bytes());
    sig[34..38].copy_from_slice(&0xc60fu32.to_le_bytes());
    code[0x120..0x120 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert_eq!(out.candidates().len(), 0);
}

#[test]
fn choice_and_attach11_do_not_run_without_an_embed_half() {
    let adapter = LucifenAdapter;
    let base = 0x00400000usize;

    let mut code = vec![0x41; 0x800];
    let choice = crate::discovery::BytePattern::must_parse(CHOICE_SIG)
        .bytes()
        .to_vec();
    code[0x300..0x300 + choice.len()].copy_from_slice(&choice);
    let a11 = crate::discovery::BytePattern::must_parse(ATTACH11_SIG)
        .bytes()
        .to_vec();
    code[0x400..0x400 + a11.len()].copy_from_slice(&a11);

    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert_eq!(out.candidates().len(), 0);
}

#[test]
fn navel_text_fun_trims_the_dollar_ampersand_prefix_and_suffix() {
    let text = b"abc$&def$\0";
    let addr = text.as_ptr() as usize;
    let slots = [0usize, addr];
    let ctx = make_ctx(slots.as_ptr() as *mut usize);
    let mut buf = FilterBuffer::from_bytes(b"");
    let mut split = None;
    navel_text_fun(&ctx, &HookParam::default(), &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"def");
}

#[test]
fn choice_text_fun_sets_the_choice_role_split() {
    let text = b"choice\0";
    let slots = [text.as_ptr() as usize];
    let ctx = make_ctx(slots.as_ptr() as *mut usize);
    let mut buf = FilterBuffer::from_bytes(b"");
    let mut split = None;
    lucifen_choice_text_fun(&ctx, &HookParam::default(), &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"choice");
    assert_eq!(split, Some(3));
}

#[test]
fn attach11_text_fun_rejects_short_strings() {
    let text = b"ab\0";
    let slots = [0usize, text.as_ptr() as usize];
    let ctx = make_ctx(slots.as_ptr() as *mut usize);
    let mut buf = FilterBuffer::from_bytes(b"");
    let mut split = None;
    lucifen11_text_fun(&ctx, &HookParam::default(), &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"");

    let long = b"abc\0";
    let slots_long = [0usize, long.as_ptr() as usize];
    let ctx = make_ctx(slots_long.as_ptr() as *mut usize);
    let mut buf = FilterBuffer::from_bytes(b"");
    let mut split = None;
    lucifen11_text_fun(&ctx, &HookParam::default(), &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"abc");
    assert_eq!(split, Some(3));
}

#[test]
fn scenario_text_fun_ltrims_control_blocks_before_emitting() {
    let _guard = LUCIFEN_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let storage = [0u8, 0x5b, 0x04, 1, 2, 3, b'A', b'B', b'C', 0];
    let addr = storage.as_ptr() as usize;
    SCENARIO_OFFSET.store(0, Ordering::Relaxed);
    let slots = [0usize];
    let mut ctx = make_ctx(slots.as_ptr() as *mut usize);
    set_ecx(&mut ctx, addr);
    let mut buf = FilterBuffer::from_bytes(b"");
    let mut split = None;
    lucifen_scenario_text_fun(&ctx, &HookParam::default(), &mut buf, &mut split);
    assert_eq!(split, Some(1));
    assert_eq!(buf.as_bytes(), b"ABC");
    restore_scenario_offset();
}

fn restore_scenario_offset() {
    SCENARIO_OFFSET.store(0, Ordering::Relaxed);
}

fn make_ctx(stack: *mut usize) -> HookContext {
    let mut ctx: HookContext = unsafe { std::mem::zeroed() };
    ctx.stack = stack;
    ctx
}

fn set_ecx(ctx: &mut HookContext, value: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        ctx.rcx = value;
    }
    #[cfg(target_arch = "x86")]
    {
        ctx.ecx = value;
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let _ = (ctx, value);
}

#[test]
fn replace_newlines_inserts_marker_and_keeps_lead_byte_pairs() {
    const MARKER: &[u8] = b"\x00\x5b\x0c\x00\x00\x00\x0e\x00\x00\x00\x00\x00\x00\x00";
    let input = [b'A', 0x82, 0xa0, b'\n', b'B'];
    let mut expected = Vec::new();
    expected.push(b'A');
    expected.push(0x82);
    expected.push(0xa0);
    expected.extend_from_slice(MARKER);
    expected.push(b'B');
    assert_eq!(lucifen_replace_newlines(&input), expected);
}

#[test]
fn replace_newlines_is_noop_without_literal_newline() {
    let input = b"plain text";
    assert_eq!(lucifen_replace_newlines(input), input.to_vec());
}

#[test]
fn scenario_region_pads_zero_up_to_zero_len() {
    let region = lucifen_scenario_region(b"hi", 5);
    assert_eq!(region, vec![b'h', b'i', 0, 0, 0]);
}

#[test]
fn scenario_region_at_least_covers_new_data_plus_nul() {
    let region = lucifen_scenario_region(b"hello", 0);
    assert_eq!(region, b"hello\0".to_vec());
}

#[test]
fn navel_rebuild_restores_prefix_and_suffix() {
    let text = b"$&kept prefix removed$";
    let bytes = lucifen_navel_rebuild(text, b"translated\0");
    assert_eq!(bytes, b"$&translated$\0");
}

#[test]
fn navel_rebuild_truncates_to_original_length() {
    let text = b"short";
    let bytes = lucifen_navel_rebuild(text, b"much longer translation\0");
    assert_eq!(bytes.len(), text.len() + 1);
    assert_eq!(&bytes[bytes.len() - 1..], b"\0");
}

#[test]
fn choice_rebuild_truncates_to_capacity() {
    let bytes = lucifen_choice_rebuild(b"abcdef\0", 3);
    assert_eq!(bytes, b"abc\0");
}

#[test]
fn embed2_region_pads_when_shorter_than_old() {
    let region = lucifen_embed2_region(b"hi\0", 6, 10);
    assert_eq!(region, vec![b'h', b'i', 0, 0, 0, 0]);
}

#[test]
fn embed2_region_truncates_to_capacity() {
    let region = lucifen_embed2_region(b"abcdef\0", 3, 3);
    assert_eq!(region, b"abc\0".to_vec());
}

#[test]
fn count_trailing_zeros_stops_at_first_nonzero() {
    let buffer = [0u8, 0, 0, 7, 0];
    let address = buffer.as_ptr() as usize;
    assert_eq!(lucifen_count_trailing_zeros(address, 1500), 3);
}

#[test]
fn count_trailing_zeros_returns_zero_when_limit_reached() {
    let buffer = [0u8; 8];
    let address = buffer.as_ptr() as usize;
    assert_eq!(lucifen_count_trailing_zeros(address, 8), 0);
}
