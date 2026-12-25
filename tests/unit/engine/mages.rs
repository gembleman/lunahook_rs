use super::*;
#[cfg(target_arch = "x86_64")]
use crate::context::HookContext;
use crate::engine::ScanEvidence;
use crate::engine::test_support::executable;

#[test]
fn compound_ranges_map_byte_swapped_codes() {
    let mut table = MagesTable::new();
    parse_compound_into(&mut table, "[E000-E01B]=あ\n[E01C]=u\n");

    assert_eq!(
        table.get(&0x00E0),
        Some(&"あ".encode_utf16().collect::<Vec<_>>())
    );

    assert_eq!(
        table.get(&0x1BE0),
        Some(&"あ".encode_utf16().collect::<Vec<_>>())
    );

    assert_eq!(table.get(&0x1CE0), Some(&vec![('u' as u16)]));

    assert_eq!(table.len(), 29);
}

#[test]
fn compound_malformed_lines_are_skipped() {
    let mut table = MagesTable::new();
    parse_compound_into(
        &mut table,
        "no equals sign\n[ZZZZ]=bad hex\n[]=too short\n[E100]=ok\n",
    );
    assert_eq!(table.len(), 1);
    assert!(table.contains_key(&0xE1));
}

#[test]
fn charset_codes_are_swapped_8000_offsets() {
    let mut table = MagesTable::new();
    parse_charset_into(&mut table, 0, "あい");
    assert_eq!(table.get(&0x0080), Some(&vec![('あ' as u32 as u16)]));
    assert_eq!(table.get(&0x0180), Some(&vec![('い' as u32 as u16)]));
}

#[test]
fn charset_newlines_are_removed_before_indexing() {
    let mut table = MagesTable::new();
    parse_charset_into(&mut table, 0, "あ\nい\r\nう");
    assert_eq!(table.get(&0x0080), Some(&vec![('あ' as u32 as u16)]));
    assert_eq!(table.get(&0x0180), Some(&vec![('い' as u32 as u16)]));
    assert_eq!(table.get(&0x0280), Some(&vec![('う' as u32 as u16)]));
    assert_eq!(table.len(), 3);
}

#[test]
fn charset_nine_uses_the_decompiled_dword_layout() {
    let mut table = MagesTable::new();
    parse_charset_into(&mut table, 9, "AB");

    assert_eq!(table.get(&0x80), Some(&vec![('A' as u16)]));

    assert_eq!(table.get(&0x0100_0080), Some(&vec![('B' as u16)]));

    let mut wide = MagesTable::new();
    parse_charset_into(&mut wide, 9, "ABC");
    assert!(wide.contains_key(&(0x80 + (2 << 24))));
}

#[test]
fn every_embedded_table_builds_non_empty() {
    for idx in 0..10 {
        assert!(
            !create_table(idx).is_empty(),
            "charset #{idx} produced no entries"
        );
    }
}

fn code_bytes(code: u16) -> Vec<u8> {
    code.to_le_bytes().to_vec()
}

fn dec(data: &[u8]) -> Vec<u16> {
    let mut table = MagesTable::new();
    table.insert(0x0080, "あ".encode_utf16().collect());
    table.insert(0x0180, "い".encode_utf16().collect());
    decode_sc3_table(|i| data.get(i).copied(), &table, false)
}

#[test]
fn decodes_chars_until_the_terminator() {
    let mut data = code_bytes(0x0080);
    data.extend(code_bytes(0x0180));
    data.push(0xFF);
    let out = dec(&data);
    assert_eq!(out, "あい".encode_utf16().collect::<Vec<_>>());
}

#[test]
fn unknown_codes_render_as_lowercase_hex_brackets() {
    let mut data = code_bytes(0x0090);
    data.push(0xFF);
    let out = dec(&data);
    assert_eq!(out, "[90]".encode_utf16().collect::<Vec<_>>());
}

#[test]
fn control_zero_is_a_space_and_line_is_a_noop() {
    let data = [0x00, 0x02, 0x00, 0xFF];
    let out = dec(&data);
    assert_eq!(out, "  ".encode_utf16().collect::<Vec<_>>());
}

#[test]
fn speaker_text_wraps_in_lenticular_brackets() {
    let mut data = vec![0x01];
    data.extend(code_bytes(0x0080));
    data.push(0x02);
    data.extend(code_bytes(0x0180));
    data.push(0xFF);
    let out = dec(&data);
    assert_eq!(out, "【あ】い".encode_utf16().collect::<Vec<_>>());
}

#[test]
fn set_color_token_walk_skips_argument_bytes() {
    let mut data = vec![0x04, 0x03, 0xAA, 0x00];
    data.extend(code_bytes(0x0080));
    data.push(0xFF);
    assert_eq!(dec(&data), " あ".encode_utf16().collect::<Vec<_>>());

    let mut data = vec![0x04, 0xA3, 0xAA, 0xBB, 0x00];
    data.extend(code_bytes(0x0080));
    data.push(0xFF);
    assert_eq!(dec(&data), " あ".encode_utf16().collect::<Vec<_>>());

    let mut data = vec![0x04, 0x00];
    data.extend(code_bytes(0x0080));
    data.push(0xFF);
    assert_eq!(dec(&data), "あ".encode_utf16().collect::<Vec<_>>());
}

#[test]
fn margin_and_font_size_controls_skip_two_bytes() {
    for control in [0x0C, 0x11, 0x12, 0x13] {
        let mut data = vec![control, 0xAA, 0xBB];
        data.extend(code_bytes(0x0080));
        data.push(0xFF);
        assert_eq!(
            dec(&data),
            "あ".encode_utf16().collect::<Vec<_>>(),
            "control {control:#x}"
        );
    }
}

#[test]
fn ruby_block_keeps_base_text_and_drops_the_rubi() {
    let mut data = vec![0x09];
    data.extend(code_bytes(0x0080));
    data.push(0x0A);
    data.extend(code_bytes(0x0180));
    data.push(0x0B);
    data.push(0x0B);
    data.push(0xFF);
    assert_eq!(dec(&data), "あ".encode_utf16().collect::<Vec<_>>());
}

#[test]
fn page_markers_above_b0_are_skipped() {
    let mut data = vec![0xB0, 0xB5, 0xBF];
    data.extend(code_bytes(0x0080));
    data.push(0xFF);
    assert_eq!(dec(&data), "あ".encode_utf16().collect::<Vec<_>>());
}

#[test]
fn charset_nine_reads_four_byte_codes() {
    let mut table = MagesTable::new();
    parse_charset_into(&mut table, 9, "A");
    let data = [0x80, 0x00, 0x00, 0x00, 0xFF];
    let mut cursor = 0usize;
    let mut out = Vec::new();
    assert!(decode_at(
        &table,
        true,
        &mut cursor,
        &mut |i: usize| data.get(i).copied(),
        &mut out
    ));
    assert_eq!(cursor, 4);
    assert_eq!(out, vec![('A' as u16)]);
}

#[test]
fn unterminated_input_stops_at_the_readable_end() {
    let data = code_bytes(0x0080);
    assert_eq!(dec(&data), "あ".encode_utf16().collect::<Vec<_>>());
}

#[test]
fn live_reader_caps_at_the_window_bound() {
    let owned = vec![0xAA; LIVE_WINDOW + 16];
    let ptr = owned.as_ptr() as usize;

    let out = decode_sc3_live(ptr, 0);
    assert!(!out.is_empty());
}

#[cfg(target_arch = "x86_64")]
fn x64_context(rcx: usize, rbx: usize) -> HookContext {
    crate::context::X64HookContext {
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
        rcx,
        rbx,
        rax: 0,
        eflags: 0,
        stack: std::ptr::null_mut(),
        xmm: [crate::context::XmmRegister { lo: 0, hi: 0 }; 16],
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn x64_rcx_text_fun_double_derefs_into_live_memory() {
    let _guard = GLOBALS_LOCK.lock().unwrap();
    GAMETYPE.store(0, Ordering::Relaxed);

    let data: &'static [u8] = &[0xAB, 0x00, 0x00, 0xFF];
    let slot = data.as_ptr() as usize;
    let context = x64_context(&raw const slot as usize, 0);
    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    mages_x64_rcx_text(&context, &hp, &mut buffer, &mut split);
    assert_eq!(
        buffer.as_utf16(),
        "[ab] ".encode_utf16().collect::<Vec<_>>()
    );

    let context = x64_context(0, 0);
    let mut buffer = FilterBuffer::new();
    mages_x64_rcx_text(&context, &hp, &mut buffer, &mut split);
    assert!(buffer.is_empty());
}

fn x86_dialog_layout(find: usize, jzoff: u8, gap: usize, modrm: u8) -> (Vec<u8>, usize) {
    let sig = crate::discovery::BytePattern::must_parse(X86_DIALOG_SIG1);
    let mut bytes = vec![0xCC; find];
    let start = bytes.len();
    bytes.extend_from_slice(sig.bytes());
    let pos = start + X86_DIALOG_SIG1_OFFSET;
    bytes[pos + 1] = jzoff;
    let landing = pos + jzoff as usize + 2;
    while bytes.len() < landing + gap + 2 {
        bytes.push(0xCC);
    }
    bytes[landing + gap] = 0x8A;
    bytes[landing + gap + 1] = modrm;
    (bytes, landing + gap)
}

#[test]
fn x86_dialog_scan_installs_both_hooks_with_default_gametype() {
    let _guard = GLOBALS_LOCK.lock().unwrap();

    let (bytes, pos) = x86_dialog_layout(0x40, 0x20, 0, 0x03);
    let base = 0x0040_0000;
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let candidates = mages_x86(&input);
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + pos);
    assert_eq!(candidates[1].address, candidates[0].address);
    assert_eq!(candidates[0].config.name, "MAGES_text");
    assert_eq!(candidates[1].config.name, "MAGES_text");
    assert_eq!(GAMETYPE.load(Ordering::Relaxed), 0);
    assert_eq!(X86_REG_KIND.load(Ordering::Relaxed), KIND_EBX);
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::NO_CONTEXT)
    );
    assert!(std::ptr::fn_addr_eq(
        candidates[0].config.text_fun.unwrap(),
        mages_x86_text_unfiltered as crate::params::TextFun
    ));
    assert!(std::ptr::fn_addr_eq(
        candidates[1].config.text_fun.unwrap(),
        mages_x86_text_filtered as crate::params::TextFun
    ));
}

#[test]
fn x86_hooks_split_when_the_hunt_advances_past_intervening_bytes() {
    let _guard = GLOBALS_LOCK.lock().unwrap();

    let base = 0x0040_0000;
    let target = 0x49_8b0usize;
    let gap = 0x10;
    let jzoff = 0x10u8;
    let landing = target - gap;
    let (bytes, _) = x86_dialog_layout(landing - 4 - jzoff as usize, jzoff, gap, 0x03);
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let candidates = mages_x86(&input);
    assert_eq!(candidates.len(), 2);
    assert_ne!(candidates[0].address, candidates[1].address);
    assert_eq!(candidates[0].address, base + landing);
    assert_eq!(candidates[1].address, base + target);
    assert!(std::ptr::fn_addr_eq(
        candidates[0].config.text_fun.unwrap(),
        mages_x86_text_unfiltered as crate::params::TextFun
    ));
    assert!(std::ptr::fn_addr_eq(
        candidates[1].config.text_fun.unwrap(),
        mages_x86_text_filtered as crate::params::TextFun
    ));
    assert_eq!(GAMETYPE.load(Ordering::Relaxed), 7);
}

#[test]
fn x86_register_hunt_maps_every_modrm_kind() {
    let _guard = GLOBALS_LOCK.lock().unwrap();
    for (modrm, kind) in [
        (0x03u8, KIND_EBX),
        (0x01, KIND_ECX),
        (0x02, KIND_EDX),
        (0x06, KIND_ESI),
        (0x07, KIND_EDI),
    ] {
        let (bytes, _) = x86_dialog_layout(0x40, 0x20, 0, modrm);
        let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
        let candidates = mages_x86(&input);
        assert_eq!(candidates.len(), 2, "modrm {modrm:#x}");
        assert_eq!(X86_REG_KIND.load(Ordering::Relaxed), kind);
    }
}

#[test]
fn x86_scan_falls_back_to_sig2_when_sig1_is_absent() {
    let _guard = GLOBALS_LOCK.lock().unwrap();
    let sig2 = crate::discovery::BytePattern::must_parse(X86_DIALOG_SIG2);
    let mut bytes = vec![0xCC; 0x40];
    let start = bytes.len();
    bytes.extend_from_slice(sig2.bytes());
    let pos = start + X86_DIALOG_SIG2_OFFSET;
    bytes[pos + 1] = 0x08;
    let landing = pos + 0x08 + 2;
    while bytes.len() < landing + 2 {
        bytes.push(0xCC);
    }
    bytes[landing] = 0x8A;
    bytes[landing + 1] = 0x07;
    let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
    let candidates = mages_x86(&input);
    assert_eq!(candidates.len(), 2);
    assert_eq!(X86_REG_KIND.load(Ordering::Relaxed), KIND_EDI);
}

#[test]
fn x86_scan_without_a_register_match_attaches_nothing() {
    let _guard = GLOBALS_LOCK.lock().unwrap();
    let (bytes, _) = x86_dialog_layout(0x40, 0x20, 0, 0x11);
    let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
    assert!(mages_x86(&input).is_empty());
}

#[test]
fn gametype_switch_covers_every_documented_title() {
    assert_eq!(gametype_for_x86(0x6e69b), 5);
    assert_eq!(gametype_for_x86(0x6e77b), 5);
    assert_eq!(gametype_for_x86(0x4ef60), 6);
    assert_eq!(gametype_for_x86(0x498b0), 7);
    assert_eq!(gametype_for_x86(0x9f723), 1);
    assert_eq!(gametype_for_x86(0xf70a6), 2);
    assert_eq!(gametype_for_x86(0x12345), 0);
}

#[test]
fn mail_scan_hops_through_the_e8_rel32() {
    let sig = crate::discovery::BytePattern::must_parse(MAIL_SIG1);
    let mut bytes = vec![0xCC; 0x40];
    let start = bytes.len();
    bytes.extend_from_slice(sig.bytes());
    let after = start + MAIL_SIG1_SIZE - 6;

    let rel: i32 = 0x40;
    bytes[after + 1..after + 5].copy_from_slice(&rel.to_le_bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let target = after + rel as usize + 5;
    let base = 0x0040_0000;
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);

    let mail = mages_mail_x86(&input).expect("mail should resolve");
    assert_eq!(mail.address, base + target);
    assert_eq!(mail.config.name, "MAGES_mail");
    assert!(mages_x86(&input).is_empty());
}

#[test]
fn ff2_finds_the_enclosing_store_slot_prologue() {
    let _guard = GLOBALS_LOCK.lock().unwrap();
    let sig = crate::discovery::BytePattern::must_parse(FF2_SIGS[4].0);
    let base = 0x1400_0000;
    let mut bytes: Vec<u8> = vec![0xCC, 0x89, 0xCC, 0x24, 0xCC, 0xCC, 0x89, 0xCC, 0x24, 0x18];
    let func_offset = 0;

    let sig_offset = 0xA00 - 0x40;
    while bytes.len() < sig_offset {
        bytes.push(0xCC);
    }
    bytes.extend_from_slice(sig.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let input = ScanEvidence::new(Architecture::X64, [executable(base, bytes)]);
    let candidate = mages_ff2(&input).expect("ff2 should hook");
    assert_eq!(candidate.address, base + func_offset);
    assert_eq!(candidate.config.name, "MAGES");
    assert_eq!(GAMETYPE.load(Ordering::Relaxed), 8);
    assert!(!candidate.config.hook_type.contains(HookType::NO_CONTEXT));
}

#[test]
fn ff_dialog_scan_hooks_the_rbx_reader() {
    let _guard = GLOBALS_LOCK.lock().unwrap();
    let sig = crate::discovery::BytePattern::must_parse(X64_DIALOG_SIG);
    let mut bytes = vec![0xCC; 0x40];
    let start = bytes.len();
    bytes.extend_from_slice(sig.bytes());
    let pos = start + X64_DIALOG_SIG_OFFSET;
    bytes[pos + 1] = 0x10;
    let landing = pos + 0x10 + 2;
    while bytes.len() < landing + 4 {
        bytes.push(0xCC);
    }

    bytes[landing..landing + 3].copy_from_slice(&[0x0F, 0xB6, 0x13]);
    bytes.push(0xCC);
    let base = 0x1400_0000;
    let input = ScanEvidence::new(Architecture::X64, [executable(base, bytes)]);
    let candidate = mages_ff(&input).expect("ff should hook");
    assert_eq!(candidate.address, base + landing as usize);
    assert_eq!(candidate.config.name, "MAGES");
    assert_eq!(GAMETYPE.load(Ordering::Relaxed), 0);
    assert!(candidate.config.hook_type.contains(HookType::NO_CONTEXT));
    assert!(std::ptr::fn_addr_eq(
        candidate.config.text_fun.unwrap(),
        mages_x64_rbx_text as crate::params::TextFun
    ));
}

#[test]
fn x64_entry_runs_both_batteries_like_the_bitwise_or() {
    let _guard = GLOBALS_LOCK.lock().unwrap();

    let base = 0x1400_0000;
    let mut bytes: Vec<u8> = vec![0xCC, 0x89, 0xCC, 0x24, 0xCC, 0xCC, 0x89, 0xCC, 0x24, 0x18];
    let func_offset = 0usize;
    while bytes.len() < 0x200 {
        bytes.push(0xCC);
    }
    bytes.extend_from_slice(crate::discovery::BytePattern::must_parse(FF2_SIGS[4].0).bytes());
    let dlg_start = bytes.len();
    bytes.extend_from_slice(crate::discovery::BytePattern::must_parse(X64_DIALOG_SIG).bytes());

    let pos = dlg_start + X64_DIALOG_SIG_OFFSET;
    bytes[pos + 1] = 0x10;
    let landing = pos + 0x10 + 2;
    while bytes.len() < landing + 4 {
        bytes.push(0xCC);
    }
    bytes[landing..landing + 3].copy_from_slice(&[0x0F, 0xB6, 0x13]);
    let input = ScanEvidence::new(Architecture::X64, [executable(base, bytes)]);
    let candidates = mages_x64(&input);
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + func_offset);
    assert!(std::ptr::fn_addr_eq(
        candidates[0].config.text_fun.unwrap(),
        mages_x64_rcx_text as crate::params::TextFun
    ));
    assert_eq!(candidates[1].address, base + landing);
    assert!(std::ptr::fn_addr_eq(
        candidates[1].config.text_fun.unwrap(),
        mages_x64_rbx_text as crate::params::TextFun
    ));

    assert_eq!(GAMETYPE.load(Ordering::Relaxed), 0);
}
