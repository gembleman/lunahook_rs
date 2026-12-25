use super::*;

fn range(base: usize, bytes: Vec<u8>) -> ScanRange {
    ScanRange::new(base, bytes, true).unwrap()
}

#[test]
fn resolves_start_after_ret_and_int3_padding() {
    let mut bytes = vec![0x41; 0x30];
    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    let scan = range(0x1000, bytes);
    assert_eq!(
        find_enclosing_aligned_function(&scan, 0x1015, MAX_FUNCTION_SIZE),
        Some(0x1010)
    );
}

#[test]
fn resolves_start_after_retn_imm16_and_nop_padding() {
    let mut bytes = vec![0x41; 0x30];
    bytes[0x0c] = 0xc2;
    bytes[0x0d] = 0x04;
    bytes[0x0e] = 0x00;
    bytes[0x0f] = 0x90;
    let scan = range(0x1000, bytes);
    assert_eq!(
        find_enclosing_aligned_function(&scan, 0x1018, MAX_FUNCTION_SIZE),
        Some(0x1010)
    );
}

#[test]
fn resolves_start_after_bare_ret_with_no_padding() {
    let mut bytes = vec![0x41; 0x30];
    bytes[0x0f] = 0xc3;
    let scan = range(0x1000, bytes);
    assert_eq!(
        find_enclosing_aligned_function(&scan, 0x1010, MAX_FUNCTION_SIZE),
        Some(0x1010)
    );
}

#[test]
fn returns_none_when_no_boundary_within_back_range() {
    let bytes = vec![0x41; MAX_FUNCTION_SIZE + 0x20];
    let scan = range(0x10000, bytes);
    assert_eq!(
        find_enclosing_aligned_function(&scan, 0x10000 + MAX_FUNCTION_SIZE, MAX_FUNCTION_SIZE),
        None
    );
}

#[test]
fn returns_none_when_the_backward_walk_would_leave_the_range() {
    let bytes = vec![0x41; 0x20];
    let scan = range(0x1000, bytes);
    assert_eq!(
        find_enclosing_aligned_function(&scan, 0x1002, MAX_FUNCTION_SIZE),
        None
    );
}

#[test]
fn is_function_boundary_rejects_unrelated_bytes() {
    assert!(!is_function_boundary([0x41, 0x41, 0x41, 0x41]));
    assert!(is_function_boundary([0xcc, 0xcc, 0xcc, 0xcc]));
    assert!(is_function_boundary([0x90, 0x90, 0x90, 0x90]));
}

fn caller_fixture(
    base: usize,
    len: usize,
    call_off: usize,
    slot_off: usize,
    align_off: usize,
    func_addr: usize,
    ptr_width: usize,
) -> ScanRange {
    let mut bytes = vec![0x41; len];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;
    let disp = (slot_off as isize - call_off as isize - 6) as u32;
    bytes[call_off + 2..call_off + 6].copy_from_slice(&disp.to_le_bytes());
    bytes[slot_off..slot_off + ptr_width]
        .copy_from_slice(&(func_addr as u64).to_le_bytes()[..ptr_width]);
    bytes[align_off..align_off + 4].copy_from_slice(&[0xcc; 4]);
    range(base, bytes)
}

#[test]
fn sig_mask_covers_the_significant_low_bytes() {
    assert_eq!(sig_mask(0xCCCCCCCC), 0xFFFFFFFF);
    assert_eq!(sig_mask(0x00AABBCC), 0x00FFFFFF);
    assert_eq!(sig_mask(0x00000001), 0x000000FF);

    assert_eq!(sig_mask(0), 0xFFFFFFFF);
}

#[test]
fn find_caller_address_resolves_the_glyph_callers_align_padding() {
    let base = 0x100000usize;
    let glyph = 0x7ff8_abc0usize;
    let scan = caller_fixture(base, 0x4000, 0x2000, 0x3000, 0x1f00, glyph, 8);
    assert_eq!(
        find_caller_address(
            &scan,
            Architecture::X64,
            glyph,
            0xCCCCCCCC,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        Some(base + 0x1f00)
    );
}

#[test]
fn find_caller_address_x86_treats_the_disp32_as_an_absolute_slot() {
    let base = 0x100000usize;
    let slot_abs = base + 0x2000;
    let glyph = 0x7ff8_abc0usize;
    let mut bytes = vec![0x41; 0x4000];
    bytes[0x3000] = 0xFF;
    bytes[0x3001] = 0x15;
    bytes[0x3002..0x3006].copy_from_slice(&(slot_abs as u32).to_le_bytes());
    bytes[0x2000..0x2004].copy_from_slice(&(glyph as u32).to_le_bytes());
    bytes[0x2f00..0x2f04].copy_from_slice(&[0xcc; 4]);
    let scan = range(base, bytes);
    assert_eq!(
        find_caller_address(
            &scan,
            Architecture::X86,
            glyph,
            0xCCCCCCCC,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        Some(base + 0x2f00)
    );
}

#[test]
fn find_caller_address_skips_foreign_slots_and_out_of_range_calls() {
    let base = 0x100000usize;
    let glyph = 0x7ff8_abc0usize;

    let foreign = caller_fixture(base, 0x4000, 0x2000, 0x3000, 0x1f00, 0x1234_5678, 8);
    assert_eq!(
        find_caller_address(
            &foreign,
            Architecture::X64,
            glyph,
            0xCCCCCCCC,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        None
    );

    let mut out = vec![0x41; 0x4000];
    out[0x2000] = 0xFF;
    out[0x2001] = 0x15;
    out[0x2002..0x2006].copy_from_slice(&100_000_000u32.to_le_bytes());
    let scan = range(base, out);
    assert_eq!(
        find_caller_address(
            &scan,
            Architecture::X64,
            glyph,
            0xCCCCCCCC,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        None
    );
}

#[test]
fn find_caller_address_reads_a_slot_from_a_separate_readable_range() {
    let text_base = 0x401000usize;
    let rdata_base = 0x495000usize;
    let slot = rdata_base + 0x40;
    let textout = 0x7ff8_abc0usize;

    let mut text = vec![0x41; 0x4000];
    text[0x1f00..0x1f04].copy_from_slice(&[0xcc; 4]);
    text[0x2000] = 0xFF;
    text[0x2001] = 0x15;
    text[0x2002..0x2006].copy_from_slice(&(slot as u32).to_le_bytes());
    let text = range(text_base, text);

    let mut rdata = vec![0u8; 0x1000];
    rdata[0x40..0x44].copy_from_slice(&(textout as u32).to_le_bytes());
    let rdata = ScanRange::new(rdata_base, rdata, false).unwrap();

    assert_eq!(
        find_caller_address(
            &text,
            Architecture::X86,
            textout,
            0xCCCCCCCC,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        None
    );

    let slots = [text.clone(), rdata];
    assert_eq!(
        find_caller_address(
            (&text, slots.as_slice()),
            Architecture::X86,
            textout,
            0xCCCCCCCC,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        Some(text_base + 0x1f00)
    );
}

#[test]
fn find_caller_address_respects_offset_and_reverse_length() {
    let base = 0x100000usize;
    let glyph = 0x7ff8_abc0usize;
    let scan = caller_fixture(base, 0x4000, 0x2000, 0x3000, 0x1f00, glyph, 8);

    assert_eq!(
        find_caller_address(&scan, Architecture::X64, glyph, 0xCCCCCCCC, 0x800, 0x2500),
        None
    );

    assert_eq!(
        find_caller_address(&scan, Architecture::X64, glyph, 0xCCCCCCCC, 0x80, 0x1000),
        None
    );
}

fn multi_caller_x86(
    base: usize,
    len: usize,
    call_off: usize,
    slot_off: usize,
    align_off: usize,
    fun: u32,
) -> ScanRange {
    let mut bytes = vec![0x41; len];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;

    bytes[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    bytes[slot_off..slot_off + 4].copy_from_slice(&fun.to_le_bytes());
    bytes[align_off..align_off + 4].copy_from_slice(&0x83ec8b55u32.to_le_bytes());
    range(base, bytes)
}

#[test]
fn find_multi_caller_address_matches_any_of_the_sigs() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;

    let scan = multi_caller_x86(base, 0x4000, 0x2000, 0x3000, 0x1f00, fun);
    assert_eq!(
        find_multi_caller_address(
            &scan,
            Architecture::X86,
            fun as usize,
            &[0xec81, 0x83ec8b55, 0x5348ec83],
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        Some(base + 0x1f00)
    );

    assert_eq!(
        find_multi_caller_address(
            &scan,
            Architecture::X86,
            fun as usize,
            &[0xec81],
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        None
    );
}

#[test]
fn find_multi_caller_address_accepts_the_8b_3d_mov_form() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;
    let mut bytes = vec![0x41; 0x4000];
    bytes[0x2000] = 0x8B;
    bytes[0x2001] = 0x3D;
    bytes[0x2002..0x2006].copy_from_slice(&(base as u32 + 0x3000).to_le_bytes());
    bytes[0x3000..0x3004].copy_from_slice(&fun.to_le_bytes());
    bytes[0x1f00..0x1f04].copy_from_slice(&0x83ec8b55u32.to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_multi_caller_address(
            &scan,
            Architecture::X86,
            fun as usize,
            &[0x83ec8b55],
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        Some(base + 0x1f00)
    );
}

#[test]
fn find_multi_caller_address_foreign_slot_is_no_match() {
    let base = 0x100000usize;
    let scan = multi_caller_x86(base, 0x4000, 0x2000, 0x3000, 0x1f00, 0x1234_5678);
    assert_eq!(
        find_multi_caller_address(
            &scan,
            Architecture::X86,
            0x7ff8_abc0,
            &[0xec81, 0x83ec8b55, 0x5348ec83],
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        None
    );
}

#[test]
fn find_multi_caller_address_requires_signature_within_reverse_window() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;
    let scan = multi_caller_x86(base, 0x4000, 0x2000, 0x3000, 0x1f00, fun);

    assert_eq!(
        find_multi_caller_address(
            &scan,
            Architecture::X86,
            fun as usize,
            &[0xec81],
            0x40,
            MEMORY_PADDING_OFFSET,
        ),
        None
    );
}

#[test]
fn find_caller_address_reverse_search_stops_at_the_range_start() {
    let base = 0x1000usize;
    let glyph = 0x7ff8_abc0usize;
    let scan = caller_fixture(base, 0x4000, 0x100, 0x2000, 0x80, glyph, 8);
    assert_eq!(
        find_caller_address(
            &scan,
            Architecture::X64,
            glyph,
            0xCCCCCCCC,
            0x800,
            MEMORY_PADDING_OFFSET
        ),
        Some(base + 0x80)
    );
}

#[test]
fn find_caller_address_follows_a_negative_x64_displacement() {
    let base = 0x1000usize;
    let glyph = 0x7ff8_abc0usize;
    let scan = caller_fixture(base, 0x4000, 0x2000, 0x1000, 0x1f00, glyph, 8);
    assert_eq!(
        find_caller_address(
            &scan,
            Architecture::X64,
            glyph,
            0xCCCCCCCC,
            0x800,
            MEMORY_PADDING_OFFSET
        ),
        Some(base + 0x1f00)
    );
}

fn far_site(
    base: usize,
    len: usize,
    call_off: usize,
    slot_off: usize,
    fun: u32,
    jmp: bool,
) -> ScanRange {
    let mut bytes = vec![0x41; len];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = if jmp { 0x25 } else { 0x15 };
    bytes[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    bytes[slot_off..slot_off + 4].copy_from_slice(&fun.to_le_bytes());
    range(base, bytes)
}

#[test]
fn find_call_address_returns_the_call_site_then_last_and_jump_forms() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;

    let scan = far_site(base, 0x4000, 0x2000, 0x3000, fun, false);
    assert_eq!(
        find_call_address(
            &scan,
            Architecture::X86,
            fun as usize,
            MEMORY_PADDING_OFFSET,
            0
        ),
        Some(base + 0x2000)
    );

    let scan = far_site(base, 0x4000, 0x2200, 0x3000, fun, true);
    assert_eq!(
        find_jump_address(
            &scan,
            Architecture::X86,
            fun as usize,
            MEMORY_PADDING_OFFSET,
            0
        ),
        Some(base + 0x2200)
    );

    let mut bytes = vec![0x41; 0x4000];
    for (off, _) in [(0x2000usize, 0usize), (0x2100, 0usize)] {
        bytes[off] = 0xFF;
        bytes[off + 1] = 0x15;
        bytes[off + 2..off + 6].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    }
    bytes[0x3000..0x3004].copy_from_slice(&fun.to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_call_address(&scan, Architecture::X86, fun as usize, 0x1000, 0x1005),
        Some(base + 0x2000)
    );
    assert_eq!(
        find_call_address(&scan, Architecture::X86, fun as usize, 0x1000, 0x1100),
        Some(base + 0x2000)
    );
}

#[test]
fn find_call_address_x64_uses_the_rip_relative_slot_shape() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;
    let scan = caller_fixture(base, 0x4000, 0x2000, 0x3000, 0x1f00, fun as usize, 8);
    assert_eq!(
        find_call_address(
            &scan,
            Architecture::X64,
            fun as usize,
            MEMORY_PADDING_OFFSET,
            0
        ),
        Some(base + 0x2000)
    );
}

#[test]
fn find_call_address_rejects_out_of_range_and_foreign_slots() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;

    let mut bytes = vec![0x41; 0x4000];
    bytes[0x2000] = 0xFF;
    bytes[0x2001] = 0x15;
    bytes[0x2002..0x2006].copy_from_slice(&100_000_000u32.to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_call_address(
            &scan,
            Architecture::X86,
            fun as usize,
            MEMORY_PADDING_OFFSET,
            0
        ),
        None
    );
}

fn last_caller_x86(
    base: usize,
    len: usize,
    call_a: usize,
    entry_a: usize,
    call_b: usize,
    entry_b: usize,
    fun: u32,
) -> ScanRange {
    let mut bytes = vec![0x41; len];
    for (call_off, entry_off) in [(call_a, entry_a), (call_b, entry_b)] {
        bytes[call_off] = 0xFF;
        bytes[call_off + 1] = 0x15;
        bytes[call_off + 2..call_off + 6].copy_from_slice(&(base as u32 + 0x4500u32).to_le_bytes());
        bytes[entry_off..entry_off + 4].copy_from_slice(&[0xcc; 4]);
    }
    bytes[0x4500..0x4504].copy_from_slice(&fun.to_le_bytes());
    range(base, bytes)
}

#[test]
fn find_last_caller_address_returns_the_highest_entry_match() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;
    let scan = last_caller_x86(base, 0x5000, 0x2000, 0x1f00, 0x2400, 0x2380, fun);

    assert_eq!(
        find_last_caller_address(
            &scan,
            Architecture::X86,
            fun as usize,
            WORD_2INT3,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        Some(base + 0x2382)
    );
}

#[test]
fn find_caller_address_after_int3_lands_on_the_non_int3_function_start() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;
    let mut bytes = vec![0x41; 0x4000];
    bytes[0x2000] = 0xFF;
    bytes[0x2001] = 0x15;
    bytes[0x2002..0x2006].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    bytes[0x3000..0x3004].copy_from_slice(&fun.to_le_bytes());

    bytes[0x1f00..0x1f06].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x55]);
    let scan = range(base, bytes);
    assert_eq!(
        find_caller_address_after_int3(
            &scan,
            Architecture::X86,
            fun as usize,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        Some(base + 0x1f05)
    );

    let mut bytes = vec![0x41; 0x4000];
    bytes[0x2000] = 0xFF;
    bytes[0x2001] = 0x15;
    bytes[0x2002..0x2006].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    bytes[0x3000..0x3004].copy_from_slice(&fun.to_le_bytes());
    bytes[0x1f00..0x1f06].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x55]);
    let scan = range(base, bytes);
    assert_eq!(
        find_last_caller_address_after_int3(
            &scan,
            Architecture::X86,
            fun as usize,
            CALLER_SEARCH_SIZE,
            MEMORY_PADDING_OFFSET,
        ),
        Some(base + 0x1f05)
    );
}

#[test]
fn caller_after_int3_none_when_the_int3_run_reaches_the_range_end() {
    let base = 0x1000usize;
    let mut bytes = vec![0x41; 0x200];
    bytes[2..7].copy_from_slice(&[0x42, 0xcc, 0xcc, 0xcc, 0x55]);
    let scan = range(base, bytes);
    assert_eq!(skip_int3_padding(&scan, base + 2), Some(base + 6));

    assert_eq!(skip_int3_padding(&scan, base + 0x1ff), None);
}

fn two_site_callers(base: usize) -> (ScanRange, (usize, usize), (usize, usize)) {
    let fun = base + 0x4000;
    let mut bytes = vec![0x41; 0x120000];

    bytes[0x3000..0x3004].copy_from_slice(&(fun as u32).to_le_bytes());

    bytes[0x2000] = 0xff;
    bytes[0x2001] = 0x15;
    bytes[0x2002..0x2006].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    bytes[0x1f00..0x1f04].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0x55]);

    bytes[0x112000] = 0xff;
    bytes[0x112001] = 0x15;
    bytes[0x112002..0x112006].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    bytes[0x111f00..0x111f04].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0x55]);
    (
        range(base, bytes),
        (base + 0x1f03, base + 0x2000),
        (base + 0x111f03, base + 0x112000),
    )
}

#[test]
fn iter_caller_address_after_int3_visits_every_pair_in_scan_order() {
    let base = 0x100000usize;
    let (scan, first, second) = two_site_callers(base);
    let mut seen = Vec::new();
    let completed = iter_caller_address_after_int3(
        &scan,
        Architecture::X86,
        base + 0x4000,
        CALLER_SEARCH_SIZE,
        MEMORY_PADDING_OFFSET,
        |caller, call| {
            seen.push((caller, call));
            true
        },
    );

    assert!(completed);

    assert_eq!(seen, vec![first, second]);
}

#[test]
fn iter_caller_address_after_int3_collects_the_last_pair_like_eushully() {
    let base = 0x100000usize;
    let (scan, _first, second) = two_site_callers(base);

    let mut last_caller = 0usize;
    let mut last_call = 0usize;
    let completed = iter_caller_address_after_int3(
        &scan,
        Architecture::X86,
        base + 0x4000,
        CALLER_SEARCH_SIZE,
        MEMORY_PADDING_OFFSET,
        |caller, call| {
            last_caller = caller;
            last_call = call;
            true
        },
    );
    assert!(completed);
    assert_eq!((last_caller, last_call), second);
}

#[test]
fn iter_caller_address_after_int3_stops_at_the_fixed_gap_like_eushully() {
    let base = 0x100000usize;
    let fun = base + 0x4000;
    let mut bytes = vec![0x41; 0x5000];
    bytes[0x3000..0x3004].copy_from_slice(&(fun as u32).to_le_bytes());

    bytes[0x2000] = 0xff;
    bytes[0x2001] = 0x15;
    bytes[0x2002..0x2006].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    bytes[0x2085] = 0xff;
    bytes[0x2086] = 0x15;
    bytes[0x2087..0x208b].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    bytes[0x1f00..0x1f04].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0x55]);
    bytes[0x1f10..0x1f14].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0x55]);
    let scan = range(base, bytes);
    let mut this_caller = 0usize;
    let mut this_call = 0usize;
    let mut prev_call = 0usize;

    let completed = iter_caller_address_after_int3(
        &scan,
        Architecture::X86,
        base + 0x4000,
        CALLER_SEARCH_SIZE,
        MEMORY_PADDING_OFFSET,
        |caller, call| {
            if call - prev_call == 133 {
                this_caller = caller;
                this_call = call;
                return false;
            }
            prev_call = call;
            true
        },
    );

    assert!(!completed);

    assert_eq!((this_caller, this_call), (base + 0x1f13, base + 0x2085));
}

#[test]
fn iter_caller_address_skips_calls_whose_slot_does_not_match() {
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x5000];

    bytes[0x3000..0x3004].copy_from_slice(&(base as u32 + 0x5000).to_le_bytes());
    bytes[0x2000] = 0xff;
    bytes[0x2001] = 0x15;
    bytes[0x2002..0x2006].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    let scan = range(base, bytes);
    let mut calls = 0usize;
    let completed = iter_caller_address(
        &scan,
        Architecture::X86,
        base + 0x4000,
        WORD_2INT3,
        CALLER_SEARCH_SIZE,
        MEMORY_PADDING_OFFSET,
        |_caller, _call| {
            calls += 1;
            true
        },
    );
    assert!(completed);
    assert_eq!(calls, 0);
}

#[test]
fn find_funcstart_reverse_scans_the_55_8b_ec_prologue() {
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x100..0x103].copy_from_slice(&[0x55, 0x8b, 0xec]);
    bytes[0x180..0x183].copy_from_slice(&[0x55, 0x8b, 0xec]);
    let scan = range(base, bytes);

    assert_eq!(
        find_funcstart(&scan, base + 0x200, 0x200),
        Some(base + 0x180)
    );

    assert_eq!(find_funcstart(&scan, base + 0x200, 0x40), None);
}

#[test]
fn find_funcstart_aligned_probes_only_aligned_addresses() {
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x101..0x104].copy_from_slice(&[0x55, 0x8b, 0xec]);

    bytes[0x160..0x163].copy_from_slice(&[0x55, 0x8b, 0xec]);
    let scan = range(base, bytes);

    assert_eq!(
        find_funcstart_aligned(&scan, base + 0x200, 0x200),
        Some(base + 0x160)
    );

    assert_eq!(find_funcstart_aligned(&scan, base + 0x200, 0x40), None);
}

#[test]
fn xrefs_reverse_scan_collects_e8_sites_in_descending_order() {
    let base = 0x100000usize;
    let target = base + 0x300;
    let mut bytes = vec![0x41; 0x400];
    for site in [0x100usize, 0x200usize] {
        bytes[site] = 0xe8;
        let rel = (target as isize - (base as isize + site as isize + 5)) as i32;
        bytes[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
    }

    bytes[0x0f0] = 0xe9;
    let rel = (target as isize - (base as isize + 0x0f0 + 5)) as i32;
    bytes[0x0f1..0x0f5].copy_from_slice(&rel.to_le_bytes());
    let scan = range(base, bytes);
    let xrefs = find_xref_reverse_check_call_op(&scan, target, 0xe8);
    assert_eq!(xrefs, vec![base + 0x200, base + 0x100]);

    assert_eq!(xrefs[1], base + 0x100);
}

#[test]
fn find_iat_call_or_mov_matches_the_far_call_and_mov_forms() {
    let base = 0x100000usize;
    let slot = base + 0x3000;
    let mut bytes = vec![0x41; 0x4000];

    bytes[0x2000] = 0x8b;
    bytes[0x2001] = 0x86;
    bytes[0x2002..0x2006].copy_from_slice(&(slot as u32).to_le_bytes());

    bytes[0x2100] = 0xff;
    bytes[0x2101] = 0x15;
    bytes[0x2102..0x2106].copy_from_slice(&(slot as u32).to_le_bytes());
    let scan = range(base, bytes);

    assert_eq!(
        find_iat_call_or_mov(&scan, slot, Some(0x11)),
        Some(base + 0x2000)
    );

    assert_eq!(
        find_iat_call_or_mov(&scan, slot, Some(0x86)),
        Some(base + 0x2000)
    );
    assert_eq!(find_iat_call_or_mov(&scan, slot, Some(0x87)), None);

    assert_eq!(find_iat_call_or_mov(&scan, slot, None), Some(base + 0x2100));

    assert_eq!(find_iat_call_or_mov(&scan, base + 0x3100, None), None);
}

fn pe32_header_only(iat_rva: u32, iat_size: u32) -> Vec<u8> {
    const E_LFANEW: usize = 0x80;
    let mut bytes = vec![0u8; 0x200];
    bytes[0x00] = b'M';
    bytes[0x01] = b'Z';
    bytes[0x3c..0x40].copy_from_slice(&(E_LFANEW as u32).to_le_bytes());
    bytes[E_LFANEW..E_LFANEW + 4].copy_from_slice(&0x0000_4550u32.to_le_bytes());
    let optional = E_LFANEW + 0x18;
    bytes[optional..optional + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    let iat_dir = optional + 0x60 + 12 * 8;
    bytes[iat_dir..iat_dir + 4].copy_from_slice(&iat_rva.to_le_bytes());
    bytes[iat_dir + 4..iat_dir + 8].copy_from_slice(&iat_size.to_le_bytes());
    bytes
}

#[test]
fn find_import_entry_resolves_across_header_and_rdata_ranges() {
    let module_base = 0x0010_0000usize;
    let iat_rva = 0x2000u32;
    let fun = 0x7788_0000usize;

    let header = ScanRange::new(module_base, pe32_header_only(iat_rva, 4), false).unwrap();
    let rdata = ScanRange::new(
        module_base + iat_rva as usize,
        (fun as u32).to_le_bytes().to_vec(),
        false,
    )
    .unwrap();

    let ranges = [header, rdata];
    assert_eq!(
        find_import_entry(&ranges, module_base, fun),
        Some(module_base + iat_rva as usize)
    );
}

#[test]
fn find_import_entry_returns_none_when_function_is_not_imported() {
    let module_base = 0x0010_0000usize;
    let iat_rva = 0x2000u32;
    let header = ScanRange::new(module_base, pe32_header_only(iat_rva, 4), false).unwrap();
    let rdata = ScanRange::new(
        module_base + iat_rva as usize,
        (0x7788_0000u32).to_le_bytes().to_vec(),
        false,
    )
    .unwrap();
    let ranges = [header, rdata];

    assert_eq!(find_import_entry(&ranges, module_base, 0x9999_9999), None);
}

#[test]
fn find_import_entry_returns_none_without_a_dos_header_at_module_base() {
    let module_base = 0x0010_0000usize;
    let ranges = [ScanRange::new(module_base, vec![0x41u8; 0x100], false).unwrap()];
    assert_eq!(find_import_entry(&ranges, module_base, 0x7788_0000), None);
}

#[test]
fn main_module_base_picks_the_smallest_range_base() {
    let ranges = [
        range(0x2000, vec![0x41; 0x10]),
        range(0x1000, vec![0x41; 0x10]),
        range(0x3000, vec![0x41; 0x10]),
    ];
    assert_eq!(main_module_base(&ranges), Some(0x1000));
    assert_eq!(main_module_base(&[]), None);
}

#[test]
fn find_call_or_jmp_rel_finds_direct_call_targets_and_skips_operands() {
    let base = 0x100000usize;
    let target = base + 0x30a0;
    let mut bytes = vec![0x41; 0x4000];

    let call = 0x2000usize;
    let rel = target.wrapping_sub(base + call + 5) as u32;
    bytes[call] = 0xe8;
    bytes[call + 1..call + 5].copy_from_slice(&rel.to_le_bytes());

    let other = 0x2100usize;
    bytes[other] = 0xe8;
    bytes[other + 1..other + 5].copy_from_slice(&0x1234_5678u32.to_le_bytes());

    let jump = 0x2200usize;
    bytes[jump] = 0xe9;
    bytes[jump + 1..jump + 5]
        .copy_from_slice(&(target.wrapping_sub(base + jump + 5) as u32).to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_call_or_jmp_rel(&scan, Architecture::X86, target, false),
        Some(base + call)
    );
    assert_eq!(
        find_call_or_jmp_rel(&scan, Architecture::X86, target, true),
        Some(base + jump)
    );

    assert_eq!(
        find_call_or_jmp_rel(&scan, Architecture::X86, base + 0x50, false),
        None
    );

    assert_eq!(
        find_call_or_jmp_rel(&scan, Architecture::X86, base + 0x9999, false),
        None
    );
}

#[test]
fn find_call_or_jmp_abs_finds_iat_slot_dispatches_with_strict_bounds() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0usize;
    let mut bytes = vec![0x41; 0x4000];

    let slot = base + 0x3000;
    bytes[0x2000] = 0xff;
    bytes[0x2001] = 0x15;
    bytes[0x2002..0x2006].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[0x3000..0x3004].copy_from_slice(&(fun as u32).to_le_bytes());

    bytes[0x2100] = 0xff;
    bytes[0x2101] = 0x25;
    bytes[0x2102..0x2106].copy_from_slice(&(slot as u32).to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(find_call_or_jmp_abs(&scan, fun, false), Some(base + 0x2000));

    assert_eq!(find_call_or_jmp_abs(&scan, fun, true), Some(base + 0x2100));

    let mut edge = vec![0x41; 0x4000];
    edge[0x1000] = 0xff;
    edge[0x1001] = 0x15;
    edge[0x1002..0x1006].copy_from_slice(&(base as u32).to_le_bytes());
    let scan_edge = range(base, edge);
    assert_eq!(find_call_or_jmp_abs(&scan_edge, fun, false), None);

    let mut outside = vec![0x41; 0x4000];
    outside[0x1000] = 0xff;
    outside[0x1001] = 0x15;
    outside[0x1002..0x1006].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    let scan_outside = range(base, outside);
    assert_eq!(find_call_or_jmp_abs(&scan_outside, fun, false), None);

    assert_eq!(find_call_or_jmp_abs(&scan, base + 0x9999, false), None);
}

#[test]
fn find_call_and_entry_rel_walks_back_to_the_function_entry() {
    let base = 0x100000usize;
    let target = base + 0x30a0;

    let entry = 0x20f0usize;
    let call = 0x2100usize;
    let mut bytes = vec![0x41; 0x4000];
    bytes[entry] = 0x55;
    bytes[entry + 1] = 0x8b;
    bytes[entry + 2] = 0xec;
    bytes[call] = 0xe8;
    bytes[call + 1..call + 5]
        .copy_from_slice(&(target.wrapping_sub(base + call + 5) as u32).to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_call_and_entry_rel(&scan, Architecture::X86, target, 0xec8b55),
        Some(base + entry)
    );

    let plain = range(base, vec![0x41; 0x4000]);
    assert_eq!(
        find_call_and_entry_rel(&plain, Architecture::X86, target, 0xec8b55),
        None
    );

    let mut no_entry = vec![0x41; 0x4000];
    no_entry[call] = 0xe8;
    no_entry[call + 1..call + 5]
        .copy_from_slice(&(target.wrapping_sub(base + call + 5) as u32).to_le_bytes());
    assert_eq!(
        find_call_and_entry_rel(&range(base, no_entry), Architecture::X86, target, 0xec8b55),
        None
    );
}

#[test]
fn find_lea_addr_all_collects_the_x86_disp32_reference_sites() {
    let base = 0x100000usize;
    let value = base + 0x3000;
    let mut bytes = vec![0x41; 0x4000];
    let mut place = |site: usize, opcode_pair: [u8; 2]| {
        bytes[site] = opcode_pair[0];
        bytes[site + 1] = opcode_pair[1];
        bytes[site + 2] = 0x24;
        let abs_site = base + site;
        let disp = value.wrapping_sub(abs_site).wrapping_sub(7) as u32;
        bytes[site + 3..site + 7].copy_from_slice(&disp.to_le_bytes());
    };
    place(0x1000, [0x4c, 0x8d]);
    place(0x1030, [0x48, 0x8d]);

    bytes[0x2000] = 0x4c;
    bytes[0x2001] = 0x8d;
    bytes[0x2002] = 0x24;
    bytes[0x2003..0x2007].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_lea_addr_all_in_range(&scan, value, base, base + 0x4000),
        vec![base + 0x1000, base + 0x1030]
    );

    assert!(find_lea_addr_all_in_range(&scan, base + 0x9999, base, base + 0x4000).is_empty());
}

fn two_word_sites(
    base: usize,
    len: usize,
    site_a: usize,
    site_b: usize,
    slot_off: usize,
    fun: u32,
    jmp: bool,
) -> ScanRange {
    let mut bytes = vec![0x41; len];
    for site in [site_a, site_b] {
        bytes[site] = 0xFF;
        bytes[site + 1] = if jmp { 0x25 } else { 0x15 };
        bytes[site + 2..site + 6].copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    }
    bytes[slot_off..slot_off + 4].copy_from_slice(&fun.to_le_bytes());
    range(base, bytes)
}

fn two_byte_sites(
    base: usize,
    len: usize,
    site_a: usize,
    site_b: usize,
    target: usize,
    op: u8,
) -> ScanRange {
    let mut bytes = vec![0x41; len];
    for site in [site_a, site_b] {
        bytes[site] = op;
        let rel = target.wrapping_sub(base + site + 5) as u32;
        bytes[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
    }
    range(base, bytes)
}

#[test]
fn find_word_call_returns_first_and_last_dispatch_site() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;
    let scan = two_word_sites(base, 0x4000, 0x2000, 0x2400, 0x3000, fun, false);
    assert_eq!(
        find_word_call(&scan, Architecture::X86, WORD_CALL, fun as usize, 0x1000, 0),
        Some(base + 0x2000)
    );
    assert_eq!(
        find_last_far_call_address(&scan, Architecture::X86, fun as usize, 0x1000, 0),
        Some(base + 0x2400)
    );

    assert_eq!(
        find_last_long_jump_address(&scan, Architecture::X86, fun as usize, 0x1000, 0),
        None
    );
    let scan_jmp = two_word_sites(base, 0x4000, 0x2000, 0x2400, 0x3000, fun, true);
    assert_eq!(
        find_last_long_jump_address(&scan_jmp, Architecture::X86, fun as usize, 0x1000, 0),
        Some(base + 0x2400)
    );

    assert_eq!(
        find_word_call(
            &scan,
            Architecture::X86,
            WORD_CALL,
            0x1234_5678usize,
            0x1000,
            0
        ),
        None
    );
}

#[test]
fn find_byte_call_returns_first_and_last_rel_target_site() {
    let base = 0x100000usize;
    let target = base + 0x3000;
    let scan = two_byte_sites(base, 0x4000, 0x2000, 0x2100, target, BYTE_CALL);
    assert_eq!(
        find_near_call_address(&scan, Architecture::X86, target, 0x1000, 0),
        Some(base + 0x2000)
    );
    assert_eq!(
        find_last_near_call_address(&scan, Architecture::X86, target, 0x1000, 0),
        Some(base + 0x2100)
    );

    assert_eq!(
        find_short_jump_address(&scan, Architecture::X86, target, 0x1000, 0),
        None
    );
    let scan_jmp = two_byte_sites(base, 0x4000, 0x2000, 0x2100, target, BYTE_JMP);
    assert_eq!(
        find_short_jump_address(&scan_jmp, Architecture::X86, target, 0x1000, 0),
        Some(base + 0x2000)
    );
    assert_eq!(
        find_last_short_jump_address(&scan_jmp, Architecture::X86, target, 0x1000, 0),
        Some(base + 0x2100)
    );

    assert_eq!(
        find_near_call_address(&scan, Architecture::X86, base + 0x9999, 0x1000, 0),
        None
    );
}

#[test]
fn x86_backward_call_wraps_at_32_bits() {
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];
    let site = 0x2005usize;

    bytes[site] = 0xE8;
    bytes[site + 1..site + 5].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let scan = range(base, bytes);
    let wrapped_target = base + 0x2009;
    assert_eq!(
        find_near_call_address(&scan, Architecture::X86, wrapped_target, 0, 0),
        Some(base + site)
    );

    assert_eq!(
        find_near_call_address(&scan, Architecture::X64, wrapped_target, 0, 0),
        None
    );
}

#[test]
fn find_push_byte_address_scans_push_imm8_pairs() {
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x120] = 0x6A;
    bytes[0x121] = 0x2A;
    bytes[0x200] = 0x68;
    bytes[0x201..0x205].copy_from_slice(&0x2Au32.to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_push_byte_address(&scan, 0x2A, base, base + 0x400),
        Some(base + 0x120)
    );
    assert_eq!(
        find_push_byte_address(&scan, 0x7F, base, base + 0x400),
        None
    );

    assert_eq!(
        find_push_byte_address(&scan, 0x2A, base, base + 0x120),
        None
    );
}

#[test]
fn iter_word_call_visits_every_site_and_stops_on_false() {
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0u32;
    let scan = two_word_sites(base, 0x4000, 0x2000, 0x2400, 0x3000, fun, false);
    let mut seen = Vec::new();
    assert!(iter_far_call_address(
        &scan,
        Architecture::X86,
        fun as usize,
        0x1000,
        0,
        |site| {
            seen.push(site);
            true
        }
    ));
    assert_eq!(seen, vec![base + 0x2000, base + 0x2400]);

    seen.clear();
    assert!(!iter_far_call_address(
        &scan,
        Architecture::X86,
        fun as usize,
        0x1000,
        0,
        |_site| false
    ));

    let scan_jmp = two_word_sites(base, 0x4000, 0x2000, 0x2400, 0x3000, fun, true);
    let mut jumps = Vec::new();
    assert!(iter_long_jump_address(
        &scan_jmp,
        Architecture::X86,
        fun as usize,
        0x1000,
        0,
        |site| {
            jumps.push(site);
            true
        }
    ));
    assert_eq!(jumps, vec![base + 0x2000, base + 0x2400]);
}

#[test]
fn iter_byte_call_visits_every_site_and_stops_on_false() {
    let base = 0x100000usize;
    let target = base + 0x3000;
    let scan = two_byte_sites(base, 0x4000, 0x2000, 0x2100, target, BYTE_CALL);
    let mut calls = Vec::new();
    assert!(iter_near_call_address(
        &scan,
        Architecture::X86,
        target,
        0x1000,
        0,
        |site| {
            calls.push(site);
            true
        }
    ));
    assert_eq!(calls, vec![base + 0x2000, base + 0x2100]);
    calls.clear();
    assert!(!iter_near_call_address(
        &scan,
        Architecture::X86,
        target,
        0x1000,
        0,
        |_| false
    ));

    let scan_jmp = two_byte_sites(base, 0x4000, 0x2000, 0x2100, target, BYTE_JMP);
    let mut jumps = Vec::new();
    assert!(iter_short_jump_address(
        &scan_jmp,
        Architecture::X86,
        target,
        0x1000,
        0,
        |site| {
            jumps.push(site);
            true
        }
    ));
    assert_eq!(jumps, vec![base + 0x2000, base + 0x2100]);
}

fn shared_entry_callers(base: usize) -> ScanRange {
    let fun = base + 0x4000;
    let mut bytes = vec![0x41; 0x5000];
    bytes[0x3000..0x3004].copy_from_slice(&(fun as u32).to_le_bytes());
    for site in [0x2000usize, 0x2085] {
        bytes[site] = 0xFF;
        bytes[site + 1] = 0x15;
        bytes[site + 2..site + 6].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    }
    bytes[0x1f00..0x1f04].copy_from_slice(&[0xcc; 4]);
    range(base, bytes)
}

#[test]
fn iter_unique_caller_address_dedups_shared_entries() {
    let base = 0x100000usize;
    let scan = shared_entry_callers(base);
    let mut entries = Vec::new();
    assert!(iter_unique_caller_address(
        &scan,
        Architecture::X86,
        base + 0x4000,
        WORD_2INT3,
        CALLER_SEARCH_SIZE,
        MEMORY_PADDING_OFFSET,
        |entry| {
            entries.push(entry);
            true
        }
    ));

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], base + 0x1f02);
}

#[test]
fn iter_unique_caller_address_after_int3_skips_padding_once_per_entry() {
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x5000];
    let fun = base + 0x4000;
    bytes[0x3000..0x3004].copy_from_slice(&(fun as u32).to_le_bytes());
    bytes[0x2000] = 0xFF;
    bytes[0x2001] = 0x15;
    bytes[0x2002..0x2006].copy_from_slice(&(base as u32 + 0x3000u32).to_le_bytes());
    bytes[0x1f00..0x1f05].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc, 0x55]);
    let scan = range(base, bytes);
    let mut starts = Vec::new();
    assert!(iter_unique_caller_address_after_int3(
        &scan,
        Architecture::X86,
        fun,
        CALLER_SEARCH_SIZE,
        MEMORY_PADDING_OFFSET,
        |start| {
            starts.push(start);
            true
        }
    ));
    assert_eq!(starts, vec![base + 0x1f04]);
}

#[test]
fn iter_aligned_near_caller_yields_aligned_function_starts() {
    let base = 0x100000usize;
    let target = base + 0x3000;

    let mut bytes = vec![0x41; 0x4000];
    for site in [0x2010usize, 0x2020] {
        let rel = target.wrapping_sub(base + site + 5) as u32;
        bytes[site] = 0xE8;
        bytes[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
    }
    bytes[0x2000 - 4..0x2000].copy_from_slice(&[0xcc; 4]);
    let scan = range(base, bytes);
    let mut funcs = Vec::new();
    assert!(iter_aligned_near_caller_address(
        &scan,
        Architecture::X86,
        target,
        MAX_FUNCTION_SIZE,
        0x1000,
        |func| {
            funcs.push(func);
            true
        }
    ));

    assert_eq!(funcs, vec![base + 0x2000]);
}

#[test]
fn aligned_near_caller_finders_resolve_function_starts() {
    let base = 0x100000usize;
    let target = base + 0x3000;
    let mut bytes = vec![0x41; 0x4000];
    let site = 0x2010usize;
    let rel = target.wrapping_sub(base + site + 5) as u32;
    bytes[site] = 0xE8;
    bytes[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());

    bytes[0x2000 - 4..0x2000].copy_from_slice(&[0xcc; 4]);

    let entry = 0x1900usize;
    bytes[entry..entry + 6].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x55]);
    bytes[0x1800 - 4..0x1800].copy_from_slice(&[0xcc; 4]);

    let far_site = 0x2100usize;
    bytes[far_site] = 0xFF;
    bytes[far_site + 1] = 0x15;
    bytes[far_site + 2..far_site + 6].copy_from_slice(&(base as u32 + 0x3500u32).to_le_bytes());
    bytes[0x3500..0x3504].copy_from_slice(&(target as u32).to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_aligned_near_caller_address(
            &scan,
            Architecture::X86,
            target,
            MAX_FUNCTION_SIZE,
            0x1000
        ),
        Some(base + 0x2000)
    );

    assert_eq!(
        find_last_aligned_near_caller_address(
            &scan,
            Architecture::X86,
            target,
            MAX_FUNCTION_SIZE,
            0x1000
        ),
        Some(base + 0x2000)
    );
}

#[test]
fn enclosing_function_after_dword_finds_exact_sig_matches() {
    let base = 0x10000usize;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x7c..0x80].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    bytes[0x13c..0x140].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_enclosing_function_after_dword(&scan, 0x1234_5678, base + 0x150, 0x200, 0x10),
        Some(base + 0x140)
    );

    assert_eq!(
        find_enclosing_function_before_dword(&scan, 0x1234_5678, base + 0x150, 0x200, 0x10),
        Some(base + 0x13c)
    );

    assert_eq!(
        find_enclosing_function_after_dword(&scan, 0x1234_5678, base + 0xf0, 0x20, 0x10),
        None
    );

    assert_eq!(
        find_enclosing_function_after_dword(&scan, 0x1234_5678, base + 0x148, 0x40, 0x4),
        Some(base + 0x140)
    );

    assert_eq!(
        find_enclosing_function_after_dword(&scan, 0x1234_5678, base + 0x150, 0x200, 0),
        None
    );
}

#[test]
fn enclosing_function_int3_and_nop_variants_use_fixed_sigs() {
    let base = 0x10000usize;
    let mut bytes = vec![0x41; 0x400];
    bytes[0xfc..0x100].copy_from_slice(&0xcccc_ccccu32.to_le_bytes());
    bytes[0x1fc..0x200].copy_from_slice(&0x9090_9090u32.to_le_bytes());
    let scan = range(base, bytes);
    assert_eq!(
        find_enclosing_function_after_int3(&scan, base + 0x180, 0x200, 0x10),
        Some(base + 0x100)
    );
    assert_eq!(
        find_enclosing_function_after_nop(&scan, base + 0x280, 0x200, 0x10),
        Some(base + 0x200)
    );

    assert_eq!(
        find_enclosing_function_after_int3(&scan, base + 0x280, 0x140, 0x10),
        None
    );
}

#[test]
fn find_bytes_all_collects_every_non_overlapping_match() {
    let base = 0x20000usize;
    let mut bytes = vec![0x41; 0x300];
    for off in [0x10usize, 0x50, 0xd0] {
        bytes[off..off + 3].copy_from_slice(&[0xde, 0xad, 0xbe]);
    }
    let scan = range(base, bytes);
    let pattern =
        BytePattern::from_bytes_mask(&[0xde, 0xad, 0xbe], &[u8::MAX; 3]).expect("pattern");
    assert_eq!(
        find_bytes_all(&scan, &pattern, base, base + 0x300),
        vec![base + 0x10, base + 0x50, base + 0xd0]
    );

    let scan_o = range(0x1000, vec![b'a'; 4]);
    let pat2 = BytePattern::from_bytes_mask(b"aa", &[u8::MAX; 2]).expect("pattern");
    assert_eq!(
        find_bytes_all(&scan_o, &pat2, 0x1000, 0x1004),
        vec![0x1000, 0x1002]
    );

    assert_eq!(
        find_bytes_all(&scan, &pattern, base, base + 0x40),
        vec![base + 0x10]
    );
    let missing = BytePattern::from_bytes_mask(&[0x99, 0x99], &[u8::MAX; 2]).expect("pattern");
    assert!(find_bytes_all(&scan, &missing, base, base + 0x300).is_empty());
}
