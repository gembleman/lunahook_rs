use super::*;
use crate::engine::test_support::{detection, evidence, executable};
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn pad_boundary(bytes: &mut [u8], entry: usize) {
    bytes[entry - 4..entry].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
}

#[test]
fn mink_detect_matches_at2_or_atm_files() {
    let adapter = MinkAdapter;
    assert_eq!(
        adapter.detect(&detection(&["voice.atm"])),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(&["bgm.at2"])),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(&["readme.txt"])),
        DetectionResult::NoMatch
    );
    let x64 = DetectionEvidence::new(Architecture::X64, ["voice.atm"]);
    assert!(matches!(
        adapter.detect(&x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn mink2_detect_requires_scr_glob() {
    let adapter = Mink2Adapter;
    assert_eq!(
        adapter.detect(&detection(&["Scr/script.sc"])),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(&["script.sc"])),
        DetectionResult::NoMatch
    );
}

#[test]
fn mink3_detect_requires_the_file_all_list() {
    let adapter = Mink3Adapter;
    assert_eq!(adapter.detect(&detection(&[])), DetectionResult::NoMatch);
    assert_eq!(
        adapter.detect(&detection(&["voice.dat"])),
        DetectionResult::NoMatch
    );
    let all: Vec<&str> = MINK3_EVIDENCE.to_vec();
    assert_eq!(adapter.detect(&detection(&all)), DetectionResult::Match);
}

#[test]
fn mink_discover_short_circuits_the_three_strategies() {
    let adapter = MinkAdapter;
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];
    let sig = crate::discovery::BytePattern::must_parse(INSERT_MINK_HOOK_SIG);
    let at = 0x1000;
    bytes[at..at + sig.len()].copy_from_slice(sig.bytes());
    let candidates = adapter
        .discover(&evidence(vec![executable(base, bytes)]))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + at + INSERT_MINK_HOOK_OFFSET);
    assert_eq!(candidates[0].config.name, "Mink");
}

#[test]
fn mink_discover_resolves_mde_pink_to_its_enclosing_function() {
    let adapter = MinkAdapter;
    let base = 0x200000usize;
    let mut bytes = vec![0x41; 0x4000];
    let sig = crate::discovery::BytePattern::must_parse(MDE_PINK_SIG);
    let at = 0x1010;
    bytes[at..at + sig.len()].copy_from_slice(sig.bytes());

    pad_boundary(&mut bytes, 0x1000);
    let candidates = adapter
        .discover(&evidence(vec![executable(base, bytes)]))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1000);
    assert_eq!(candidates[0].config.name, "MdePink");
}

#[test]
fn mink_discover_prefers_mink2_over_insert_mink_hook() {
    let adapter = MinkAdapter;
    let base = 0x200000usize;
    let mut bytes = vec![0x41; 0x4000];
    let sig2 = crate::discovery::BytePattern::must_parse(MINK2_SIG);
    let at = 0x1100;
    bytes[at..at + sig2.len()].copy_from_slice(sig2.bytes());
    pad_boundary(&mut bytes, 0x1100);

    let sigi = crate::discovery::BytePattern::must_parse(INSERT_MINK_HOOK_SIG);
    let ati = 0x2000;
    bytes[ati..ati + sigi.len()].copy_from_slice(sigi.bytes());
    let candidates = adapter
        .discover(&evidence(vec![executable(base, bytes)]))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1100);
    assert_eq!(candidates[0].config.name, "Mink2");
}

#[test]
fn mink2_sig_requires_the_full_twelve_byte_wildcard_run() {
    let adapter = MinkAdapter;
    let base = 0x500000usize;
    let mut bytes = vec![0xcc; 0x4000];
    let at = 0x1100;
    let instance: Vec<u8> = [
        &[0x80u8, 0xfb, 0x81][..],
        &[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
        ][..],
        &[0x72, 0x05],
        &[0x80, 0xfb, 0x9f],
        &[0x76, 0x08],
        &[0x8a, 0xcb],
        &[0x80, 0xc1, 0x20],
        &[0x80, 0xf9, 0x1c],
        &[0x77, 0x13],
        &[0x0f, 0xb6, 0xc3],
        &[0xc1, 0xe3, 0x08],
        &[0x03, 0xd8],
        &[0x83, 0xc0, 0x01],
        &[0x89, 0x45, 0x24, 0x14],
        &[0x89, 0x5d, 0x24, 0x18],
        &[0xeb, 0x08],
    ]
    .concat();
    assert_eq!(instance.len(), 53);
    bytes[at..at + instance.len()].copy_from_slice(&instance);
    pad_boundary(&mut bytes, at);
    let candidates = adapter
        .discover(&evidence(vec![executable(base, bytes)]))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + at);
    assert_eq!(candidates[0].config.name, "Mink2");
}

#[test]
fn mink2_attach_returns_all_or_nothing() {
    let adapter = Mink2Adapter;
    let base = 0x300000usize;
    let sig = crate::discovery::BytePattern::must_parse(MINK2_ATTACH_SIG);

    let mut a = vec![0x41; 0x3000];
    let at1 = 0x1000;
    a[at1..at1 + sig.len()].copy_from_slice(sig.bytes());
    pad_boundary(&mut a, at1);
    let mut b = vec![0x42; 0x3000];
    let at2 = 0x1200;
    b[at2..at2 + sig.len()].copy_from_slice(sig.bytes());
    pad_boundary(&mut b, at2);
    let scan = ScanEvidence::new(
        Architecture::X86,
        vec![executable(base, a), executable(base + 0x10000, b)],
    );
    let candidates = adapter.discover(&scan).candidates().to_vec();
    assert_eq!(candidates.len(), 2);
    for candidate in &candidates {
        assert_eq!(candidate.config.name, "Mink");
        assert_eq!(
            candidate.config.extraction.source,
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
        );
        assert_eq!(
            candidate.config.extraction.length_offset,
            Some(LengthOffset::new(3).unwrap())
        );
    }
}

#[test]
fn mink2_attach_aborts_on_a_match_without_a_function_boundary() {
    let adapter = Mink2Adapter;
    let base = 0x300000usize;
    let sig = crate::discovery::BytePattern::must_parse(MINK2_ATTACH_SIG);
    let mut bytes = vec![0x41; 0x3000];
    let at = 0x1000;
    bytes[at..at + sig.len()].copy_from_slice(sig.bytes());

    assert_eq!(
        adapter.discover(&evidence(vec![executable(base, bytes)])),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn mink2_attach_skips_non_executable_ranges() {
    let adapter = Mink2Adapter;
    let base = 0x300000usize;
    let sig = crate::discovery::BytePattern::must_parse(MINK2_ATTACH_SIG);
    let mut bytes = vec![0x41; 0x3000];
    let at = 0x1000;
    bytes[at..at + sig.len()].copy_from_slice(sig.bytes());
    pad_boundary(&mut bytes, at);

    let range = ScanRange::new(base, bytes, false).unwrap();
    assert_eq!(
        adapter.discover(&evidence(vec![range])),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn mink3_discover_resolves_to_the_100_window_function() {
    let adapter = Mink3Adapter;
    let base = 0x400000usize;
    let sig = crate::discovery::BytePattern::must_parse(MINK3_SIG);
    let mut bytes = vec![0x41; 0x4000];
    let at = 0x1200;
    bytes[at..at + sig.len()].copy_from_slice(sig.bytes());
    pad_boundary(&mut bytes, at);
    let candidates = adapter
        .discover(&evidence(vec![executable(base, bytes)]))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + at);
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING
            .union(HookType::EMBED_ABLE)
            .union(HookType::EMBED_AFTER_OVERWRITE)
            .union(HookType::EMBED_DYNA_SJIS)
    );
}

#[cfg(target_arch = "x86")]
fn map_low(bytes: &[u8]) -> (usize, ()) {
    (bytes.as_ptr() as usize, ())
}
#[cfg(all(windows, target_arch = "x86_64"))]
fn map_low(bytes: &[u8]) -> (usize, *mut core::ffi::c_void) {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };

    let mut mapped: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut hint = 0x10000usize;
    while hint < 0x8000_0000 && mapped.is_null() {
        mapped = unsafe {
            VirtualAlloc(
                hint as *const core::ffi::c_void,
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        hint += 0x1_0000;
    }
    assert!(
        !mapped.is_null(),
        "VirtualAlloc could not map a page below 4 GiB"
    );

    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), mapped.cast(), bytes.len()) };
    (mapped as usize, mapped)
}
#[cfg(not(any(target_arch = "x86", all(windows, target_arch = "x86_64"))))]
fn map_low(_bytes: &[u8]) -> (usize, ()) {
    (0, ())
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn release_low(guard: *mut core::ffi::c_void) {
    unsafe {
        windows_sys::Win32::System::Memory::VirtualFree(
            guard.cast(),
            0,
            windows_sys::Win32::System::Memory::MEM_RELEASE,
        );
    }
}
#[cfg(not(all(windows, target_arch = "x86_64")))]
fn release_low<T>(_guard: T) {}

fn x86_fixture() -> (Box<[usize; 64]>, crate::context::HookContext, *mut u8) {
    use crate::context::HookContext;
    let mut stack = Box::new([0usize; 64]);

    let anchor = unsafe { stack.as_mut_ptr().add(16) };
    let base = anchor as *mut u8;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = anchor;
    (stack, context, base)
}

fn write_reg(base: *mut u8, reg: Register, value: u32) {
    unsafe {
        (base.offset(reg.reg_offset() as isize) as *mut u32).write_unaligned(value);
    }
}

#[test]
fn special_hook_mink_emits_a_two_byte_lead_unit_and_stack_split() {
    let ch = 0x0000_9082u32.to_le_bytes();
    let (ch_ptr, guard) = map_low(&ch);
    if ch_ptr == 0 {
        return;
    }
    let (_stack, context, base) = x86_fixture();

    unsafe {
        write_reg(base, Register::Eax, ch_ptr as u32);

        (base.offset(25 * 4) as *mut u32).write_unaligned(0x1234_5678);
    }
    let hp = HookConfig::mink().hook_param(0x1000).unwrap();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    special_hook_mink(&context, &hp, &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), &[0x82, 0x90]);
    assert_eq!(split, Some(0x1234_5678));
    assert_eq!(lead_byte_table(0x82), 2);
    assert!(is_shiftjis_lead_byte(0x82));
    release_low(guard);
}

#[test]
fn special_hook_mink_skips_ascii_punctuation() {
    let ch = 0x0000_003au32.to_le_bytes();
    let (ch_ptr, guard) = map_low(&ch);
    if ch_ptr == 0 {
        return;
    }
    let (_stack, context, base) = x86_fixture();
    write_reg(base, Register::Eax, ch_ptr as u32);
    let hp = HookConfig::mink().hook_param(0x1000).unwrap();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    special_hook_mink(&context, &hp, &mut buffer, &mut split);
    assert!(buffer.is_empty());
    release_low(guard);
}

#[test]
fn special_hook_mink_skips_non_lead_bytes() {
    let ch = 0x0000_0041u32.to_le_bytes();
    let (ch_ptr, guard) = map_low(&ch);
    if ch_ptr == 0 {
        return;
    }
    let (_stack, context, base) = x86_fixture();
    write_reg(base, Register::Eax, ch_ptr as u32);
    let hp = HookConfig::mink().hook_param(0x1000).unwrap();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    special_hook_mink(&context, &hp, &mut buffer, &mut split);
    assert!(buffer.is_empty());
    release_low(guard);
}

#[test]
fn mde_pink_text_fun_classifies_the_split_and_reads_edx() {
    let text = b"OK";
    let (text_ptr, guard) = map_low(text);
    if text_ptr == 0 {
        return;
    }
    let (_stack, context, base) = x86_fixture();

    unsafe {
        (base.offset(5 * 4) as *mut u32).write_unaligned(0xff00_0000);

        write_reg(base, Register::Edx, text_ptr as u32);
    }
    let hp = HookConfig::mink_de_pink().hook_param(0x1000).unwrap();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    mde_pink_text_fun(&context, &hp, &mut buffer, &mut split);
    assert_eq!(split, Some(2));
    assert_eq!(buffer.as_bytes(), b"OK");
    release_low(guard);
}

#[test]
fn mde_pink_text_fun_emits_nothing_for_other_split_values() {
    let text = b"garbage";
    let (text_ptr, guard) = map_low(text);
    if text_ptr == 0 {
        return;
    }
    let (_stack, context, base) = x86_fixture();

    unsafe {
        (base.offset(5 * 4) as *mut u32).write_unaligned(0x0123_4567);
        write_reg(base, Register::Edx, text_ptr as u32);
    }
    let hp = HookConfig::mink_de_pink().hook_param(0x1000).unwrap();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    mde_pink_text_fun(&context, &hp, &mut buffer, &mut split);
    assert_eq!(split, Some(0x0123_4567));
    assert!(buffer.is_empty());
    release_low(guard);
}

#[test]
fn mink_configs_carry_the_original_hook_params() {
    let param = HookConfig::mink_2().hook_param(0x1000).unwrap();
    assert_eq!(param.offset, 16);
    assert_eq!(param.split, 32);
    assert!(param.flags.contains(HookType::USING_SPLIT));

    let param = HookConfig::mink().hook_param(0x1000).unwrap();
    assert_eq!(param.offset, -8);
    assert!(param.flags.contains(HookType::USING_CHAR));
    assert!(param.text_fun.is_some());

    let param = HookConfig::mink_3().hook_param(0x1000).unwrap();
    assert!(param.flags.contains(HookType::EMBED_AFTER_OVERWRITE));
    assert_eq!(param.offset, 4);
}

#[test]
fn mink_falls_back_to_m3_last() {
    let m3: Vec<u8> = M3_SIG
        .split(' ')
        .map(|b| u8::from_str_radix(b, 16).unwrap_or(0x11))
        .collect();
    let older: Vec<u8> = INSERT_MINK_HOOK_SIG
        .split(' ')
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect();
    let found = |mut bytes: Vec<u8>| {
        bytes.push(0x90);
        let range = crate::engine::ScanRange::new(0x40000, bytes, true).unwrap();
        let data = crate::engine::ScanEvidence::new(Architecture::X86, [range]);
        match MinkAdapter.discover(&data) {
            DiscoveryResult::Found(c) => Some((c[0].address, c[0].config)),
            _ => None,
        }
    };

    assert_eq!(found(m3.clone()), Some((0x40000, HookConfig::mink_m3())));

    let mut miss = m3.clone();
    miss[0] = 0x8b;
    assert_eq!(found(miss), None);

    let mut both = m3;
    both.extend(older);
    assert_eq!(found(both).unwrap().1, HookConfig::mink());
}
