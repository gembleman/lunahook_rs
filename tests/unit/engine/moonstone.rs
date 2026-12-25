use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_when_all_archives_present_on_x86() {
    let input = DetectionEvidence::new(Architecture::X86, ARCHIVE_FILES.iter().copied());
    assert_eq!(MoonstoneAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_rejects_missing_archive_or_x64() {
    let partial = DetectionEvidence::new(Architecture::X86, ["bgm.pak", "data.pak"]);
    assert_eq!(MoonstoneAdapter.detect(&partial), DetectionResult::NoMatch);

    let x64 = DetectionEvidence::new(Architecture::X64, ARCHIVE_FILES.iter().copied());
    assert_wrong_arch(
        MoonstoneAdapter.detect(&x64),
        Architecture::X86,
        Architecture::X64,
    );
}

#[test]
fn discover_locates_signature() {
    let base = 0x00400000;
    let mut bytes = vec![0x90; 0x1000];
    let sig = [
        0x8a, 0x02, 0x47, 0x42, 0x3c, 0x81, 0x72, 0x04, 0x3c, 0x9f, 0x76, 0x10, 0x3c, 0xe0, 0x72,
        0x04, 0x3c, 0xfc, 0x76, 0x08, 0x3c, 0x5c, 0x76, 0x06, 0x3c, 0x70, 0x73, 0x02, 0x42,
    ];
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = MoonstoneAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.flags, HookType::USING_STRING);
}

#[test]
fn filter_fun_handles_markers_and_odd_tails() {
    let dummy_hp = HookParam::default();

    let mut buf = FilterBuffer::from_bytes(b"\x81\x89Hello\x81\x6fWorld\x81\x70");
    moonstone_filter_fun(&mut buf, &dummy_hp);
    assert_eq!(buf.as_bytes(), b"HelloWorld");

    let mut buf_hat = FilterBuffer::from_bytes(b"Test^");
    moonstone_filter_fun(&mut buf_hat, &dummy_hp);
    assert_eq!(buf_hat.as_bytes(), b"Test\x81\x42");

    let mut buf_under = FilterBuffer::from_bytes(b"Test_");
    moonstone_filter_fun(&mut buf_under, &dummy_hp);
    assert_eq!(buf_under.as_bytes(), b"Test\x81\x76");

    let mut buf_b = FilterBuffer::from_bytes(b"Testb");
    moonstone_filter_fun(&mut buf_b, &dummy_hp);
    assert_eq!(buf_b.as_bytes(), b"Test\x81\x48");

    let mut buf_a = FilterBuffer::from_bytes(b"Testa");
    moonstone_filter_fun(&mut buf_a, &dummy_hp);
    assert_eq!(buf_a.as_bytes(), b"Test\x81\x6a");

    let mut buf_bracket = FilterBuffer::from_bytes(b"Test]");
    moonstone_filter_fun(&mut buf_bracket, &dummy_hp);
    assert_eq!(buf_bracket.as_bytes(), b"Test");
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
fn text_fun_extracts_when_edi_zero() {
    let dummy_hp = HookParam::default();
    let mut split = None;

    let text = b"Moonstone Dialogue\0";
    let (text_ptr, guard) = map_low(text);
    if text_ptr == 0 {
        return;
    }

    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.edi = 0;
        context.edx = text_ptr;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdi = 0;
        context.rdx = text_ptr;
    }

    let mut buf = FilterBuffer::new();
    moonstone_text_fun(&context, &dummy_hp, &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"Moonstone Dialogue");

    #[cfg(target_arch = "x86")]
    {
        context.edi = 1;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdi = 1;
    }
    let mut buf_empty = FilterBuffer::new();
    moonstone_text_fun(&context, &dummy_hp, &mut buf_empty, &mut split);
    assert!(buf_empty.is_empty());

    release_low(guard);
}
