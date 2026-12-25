use super::*;
use crate::engine::DetectionEvidence;
use crate::engine::test_support::{detection, evidence, executable};

fn pad_boundary(bytes: &mut [u8], entry: usize) {
    bytes[entry - 4..entry].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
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

fn x86_fixture() -> (Box<[usize; 64]>, HookContext) {
    let mut stack = Box::new([0usize; 64]);

    let anchor = unsafe { stack.as_mut_ptr().add(16) };
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = anchor;
    (stack, context)
}

#[test]
fn detect_requires_the_two_file_all_globs_at_the_x86_gate() {
    let adapter = Typemoon32Adapter;

    assert_eq!(
        adapter.detect(&detection(&["data00.p", "0.p"])),
        DetectionResult::Match
    );

    assert_eq!(
        adapter.detect(&detection(&["data00.p"])),
        DetectionResult::NoMatch
    );

    assert_eq!(
        adapter.detect(&detection(&["data.hfa"])),
        DetectionResult::NoMatch
    );

    let x64 = DetectionEvidence::new(Architecture::X64, ["data00.p", "0.p"]);
    assert!(matches!(
        adapter.detect(&x64),
        DetectionResult::Unsupported { .. }
    ));
    assert!(!adapter.is_engine_certain());
}

#[test]
#[allow(unpredictable_function_pointer_comparisons)]
fn discover_locates_signature_and_enclosing_function() {
    let adapter = Typemoon32Adapter;
    let base = 0x100000usize;
    let sig = crate::discovery::BytePattern::must_parse(TYPEMOON_SIG);
    let mut bytes = vec![0x41; 0x4000];
    let at = 0x1200usize;
    bytes[at..at + sig.len()].copy_from_slice(sig.bytes());
    pad_boundary(&mut bytes, at);
    let candidates = adapter
        .discover(&evidence(vec![executable(base, bytes)]))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, base + at);
    assert_eq!(candidates[0].config.name, "TYPEMOON");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING | HookType::NO_CONTEXT
    );
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4)))
    );

    assert_eq!(
        candidates[0].config.text_fun,
        Some(typemoon_text_fun as crate::params::TextFun)
    );

    assert_eq!(
        adapter.discover(&evidence(vec![executable(base, vec![0x41; 0x4000])])),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn typemoon_text_fun_splits_at_the_first_unprefixed_backslash() {
    let (_stack, context) = x86_fixture();

    let text = b"abc\\name\\more\0";
    let (ptr, guard) = map_low(text);
    if ptr == 0 {
        return;
    }
    write_stack_string(&context, ptr as u32);
    let mut out = FilterBuffer::new();
    typemoon_text_fun(&context, &HookParam::new(0), &mut out, &mut None);
    assert_eq!(out.as_bytes(), b"abc");
    release_low(guard);
}

#[test]
fn typemoon_text_fun_resumes_past_a_lead_prefixed_backslash() {
    let (_stack, context) = x86_fixture();

    let text = b"\x81\\morning\\more\0";
    let (ptr, guard) = map_low(text);
    if ptr == 0 {
        return;
    }
    write_stack_string(&context, ptr as u32);
    let mut out = FilterBuffer::new();
    typemoon_text_fun(&context, &HookParam::new(0), &mut out, &mut None);
    assert_eq!(out.as_bytes(), b"\x81\\morning");
    release_low(guard);
}

#[test]
fn typemoon_text_fun_handles_leading_backslash_newline_and_tail() {
    let (_stack, context) = x86_fixture();

    let text = b"\\x81\\more\0";
    let (ptr, guard) = map_low(text);
    if ptr == 0 {
        return;
    }
    write_stack_string(&context, ptr as u32);
    let mut out = FilterBuffer::new();
    typemoon_text_fun(&context, &HookParam::new(0), &mut out, &mut None);
    assert_eq!(out.as_bytes(), b"");
    release_low(guard);

    let text = b"a\nb\\c\0";
    let (ptr, guard) = map_low(text);
    if ptr == 0 {
        return;
    }
    write_stack_string(&context, ptr as u32);
    let mut out = FilterBuffer::new();
    typemoon_text_fun(&context, &HookParam::new(0), &mut out, &mut None);
    assert_eq!(out.as_bytes(), b"ab");
    release_low(guard);

    let text = b"abc\\\0";
    let (ptr, guard) = map_low(text);
    if ptr == 0 {
        return;
    }
    write_stack_string(&context, ptr as u32);
    let mut out = FilterBuffer::new();
    typemoon_text_fun(&context, &HookParam::new(0), &mut out, &mut None);
    assert_eq!(out.as_bytes(), b"abc");
    release_low(guard);
}

fn write_stack_string(context: &HookContext, ptr: u32) {
    unsafe {
        let base = context.stack as *mut u8;
        (base.add(4 * 4) as *mut u32).write_unaligned(ptr);
    }
}

#[test]
fn typemoon_text_fun_stops_after_a_kanji_whose_trail_looks_like_a_lead_byte() {
    let (_stack, context) = x86_fixture();
    let (ptr, guard) = map_low(b"\x88\x9f\\n\0");
    if ptr == 0 {
        return;
    }
    write_stack_string(&context, ptr as u32);
    let mut out = FilterBuffer::new();
    typemoon_text_fun(&context, &HookParam::new(0), &mut out, &mut None);
    assert_eq!(out.as_bytes(), b"\x88\x9f");
    release_low(guard);
}
