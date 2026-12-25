use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_when_all_archives_present_on_x86() {
    let input = DetectionEvidence::new(
        Architecture::X86,
        ["data.PK", "game.PK0", "bgm.PKA", "voice.PKB", "se.PKC"],
    );
    assert_eq!(AdvSystemAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_rejects_missing_archive_or_x64() {
    let partial = DetectionEvidence::new(Architecture::X86, ["data.PK", "game.PK0"]);
    assert_eq!(AdvSystemAdapter.detect(&partial), DetectionResult::NoMatch);

    let x64 = DetectionEvidence::new(
        Architecture::X64,
        ["data.PK", "game.PK0", "bgm.PKA", "voice.PKB", "se.PKC"],
    );
    assert_wrong_arch(
        AdvSystemAdapter.detect(&x64),
        Architecture::X86,
        Architecture::X64,
    );
}

#[test]
fn filters_behave_as_expected() {
    let mut buf = FilterBuffer::from_bytes(b"hello\r\nworld");
    let dummy_hp = HookParam::default();
    advsystem_prolog_filter_fun(&mut buf, &dummy_hp);
    assert_eq!(buf.as_bytes(), b"hello\nworld");

    let mut buf2 = FilterBuffer::from_bytes(b"line1\r\nline2$L");
    advsystem_text_filter_fun(&mut buf2, &dummy_hp);
    assert_eq!(buf2.as_bytes(), b"line1\nline2");
}

#[test]
fn discover_requires_all_three_hooks() {
    let base = 0x00400000;
    let mut bytes = vec![0x90; 0x3000];

    let prolog_bytes = [
        0x80, 0x7e, 0x08, 0x00, 0x8b, 0x7e, 0x0c, 0x89, 0x06, 0x0f, 0x85, 0x11, 0x22, 0x33, 0x44,
        0x8b, 0x4e, 0x10, 0x8a, 0x04, 0x39, 0x83, 0xc1, 0x01, 0x84, 0xc0, 0x89, 0x4e, 0x10, 0x74,
        0x05, 0x3c, 0x0a, 0x74, 0x04, 0x3c, 0x0d, 0x74, 0x02,
    ];
    bytes[0x100..0x100 + prolog_bytes.len()].copy_from_slice(&prolog_bytes);

    let text_bytes = [
        0x83, 0xbf, 0x2c, 0x03, 0x00, 0x00, 0x00, 0x8b, 0x8f, 0xa8, 0x02, 0x00, 0x00, 0x8b, 0x59,
        0x04, 0x0f, 0x85, 0x01, 0x02, 0x03, 0x04, 0x80, 0x7f, 0x30, 0x00, 0x0f, 0x85, 0x05, 0x06,
        0x07, 0x08, 0x8b, 0x87, 0xb4, 0x02, 0x00, 0x00, 0x8a, 0x14, 0x18, 0x8d, 0x48, 0x01, 0x0f,
        0xb6, 0xc2, 0x83, 0xf8, 0x24, 0x89, 0x8f, 0xb4, 0x02, 0x00, 0x00, 0x0f, 0x87, 0x09, 0x0a,
        0x0b, 0x0c,
    ];
    bytes[0x500..0x500 + text_bytes.len()].copy_from_slice(&text_bytes);

    let range1 = ScanRange::new(base, bytes.clone(), true).unwrap();
    let input1 = ScanEvidence::new(Architecture::X86, vec![range1]);
    assert_eq!(
        AdvSystemAdapter.discover(&input1),
        super::DiscoveryResult::NoMatch
    );

    let name_bytes = [
        0x53, 0x55, 0x8b, 0x6c, 0x24, 0x10, 0x56, 0x8b, 0xf0, 0x8a, 0x1e, 0x84, 0xdb, 0x74, 0x05,
        0x57, 0x0f, 0xb6, 0xfb, 0x57, 0x83, 0xc6, 0x01, 0xe8, 0x11, 0x22, 0x33, 0x44, 0x83, 0xc4,
        0x04, 0x85, 0xc0, 0x75, 0x05, 0xf6, 0x87, 0x55, 0x66, 0x77, 0x88, 0x04, 0x74, 0x02, 0x8a,
        0xe3, 0x83, 0xc6, 0x01, 0x8a, 0x46, 0xff, 0xeb, 0x01,
    ];
    bytes[0x900..0x900 + name_bytes.len()].copy_from_slice(&name_bytes);

    let range2 = ScanRange::new(base, bytes, true).unwrap();
    let input2 = ScanEvidence::new(Architecture::X86, vec![range2]);
    let res = AdvSystemAdapter.discover(&input2);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 3);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[1].address, base + 0x500);
    assert_eq!(candidates[2].address, base + 0x900);

    let hp_name = candidates[2]
        .config
        .hook_param(candidates[2].address)
        .unwrap();
    assert_eq!(hp_name.offset, Register::Eax.reg_offset());
    assert!(hp_name.flags.contains(HookType::EMBED_AFTER_NEW));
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

#[test]
fn text_fun_extracts_strings_safely() {
    let dummy_hp = HookParam::default();
    let mut split = None;

    let text_bytes = b"Prolog String\0";
    let (text_ptr, text_guard) = map_low(text_bytes);
    if text_ptr == 0 {
        return;
    }

    let prolog_bytes = vec![0u8; 32];
    let (prolog_ptr, prolog_guard) = map_low(&prolog_bytes);
    if prolog_ptr == 0 {
        release_low(text_guard);
        return;
    }
    unsafe {
        let base = prolog_ptr as *mut u8;
        std::ptr::write_unaligned(base.add(12) as *mut u32, text_ptr as u32);
        std::ptr::write_unaligned(base.add(16) as *mut u32, 0);
    }

    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.esi = prolog_ptr;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rsi = prolog_ptr;
    }

    let mut buf = FilterBuffer::new();
    advsystem_prolog_text_fun(&context, &dummy_hp, &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"Prolog String");

    unsafe {
        let base = prolog_ptr as *mut u8;
        std::ptr::write_unaligned(base.add(16) as *mut u32, 1);
    }
    let mut buf_empty = FilterBuffer::new();
    advsystem_prolog_text_fun(&context, &dummy_hp, &mut buf_empty, &mut split);
    assert!(buf_empty.is_empty());

    release_low(text_guard);
    release_low(prolog_guard);

    let body_bytes = b"Dialogue Text$L\0";
    let (body_ptr, body_guard) = map_low(body_bytes);
    if body_ptr == 0 {
        return;
    }

    let inner_bytes = vec![0u8; 32];
    let (inner_ptr, inner_guard) = map_low(&inner_bytes);
    if inner_ptr == 0 {
        release_low(body_guard);
        return;
    }
    unsafe {
        let base = inner_ptr as *mut u8;
        std::ptr::write_unaligned(base.add(4) as *mut u32, body_ptr as u32);
    }

    let edi_bytes = vec![0u8; 800];
    let (edi_ptr, edi_guard) = map_low(&edi_bytes);
    if edi_ptr == 0 {
        release_low(body_guard);
        release_low(inner_guard);
        return;
    }
    unsafe {
        let base = edi_ptr as *mut u8;
        std::ptr::write_unaligned(base.add(680) as *mut u32, inner_ptr as u32);
        std::ptr::write_unaligned(base.add(692) as *mut u32, 0);
    }

    let mut context2: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context2.edi = edi_ptr;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context2.rdi = edi_ptr;
    }

    let mut buf2 = FilterBuffer::new();
    advsystem_text_text_fun(&context2, &dummy_hp, &mut buf2, &mut split);
    assert_eq!(buf2.as_bytes(), b"Dialogue Text$L");

    advsystem_text_filter_fun(&mut buf2, &dummy_hp);
    assert_eq!(buf2.as_bytes(), b"Dialogue Text");

    release_low(body_guard);
    release_low(inner_guard);
    release_low(edi_guard);
}

#[test]
fn prolog_rebuild_restores_crlf_and_truncates_to_origin_len() {
    let bytes = advsystem_prolog_rebuild(b"a\nb\nc\0", 3);
    assert_eq!(bytes, b"a\r\n\0");
}

#[test]
fn prolog_rebuild_keeps_short_translation_untouched() {
    let bytes = advsystem_prolog_rebuild(b"ok\0ignored", 100);
    assert_eq!(bytes, b"ok\0");
}

#[test]
fn text_rebuild_restores_l_suffix_only_when_flagged() {
    let with_suffix = advsystem_text_rebuild(b"line\n\0", true, 100);
    assert_eq!(with_suffix, b"line\r\n$L\0");

    let without_suffix = advsystem_text_rebuild(b"line\n\0", false, 100);
    assert_eq!(without_suffix, b"line\r\n\0");
}

#[test]
fn text_rebuild_truncates_to_origin_len() {
    let bytes = advsystem_text_rebuild(b"abcdef\0", false, 3);
    assert_eq!(bytes, b"abc\0");
}
