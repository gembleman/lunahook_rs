use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_all_three_arc_files() {
    let adapter = GrooverAdapter;
    let ok = DetectionEvidence::new(
        Architecture::X86,
        ["Data/GRP.ARC", "Data/SCR.ARC", "Data/SND.ARC"],
    );
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, ["Data/GRP.ARC"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn without_snr_export_runs_green_green3() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x90u8; 0x3000];

    let all_sig = crate::discovery::BytePattern::must_parse(SIG_G3_ALL);
    for (i, b) in all_sig.bytes().iter().enumerate() {
        bytes[0x200 + i] = *b;
    }

    let literal = crate::discovery::BytePattern::must_parse(DATA_LITERAL);
    for (i, b) in literal.bytes().iter().enumerate() {
        bytes[0x1000 + i] = *b;
    }
    let lit_addr = base + 0x1000;
    bytes[0x1800] = 0x68;
    bytes[0x1801..0x1805].copy_from_slice(&(lit_addr as u32).to_le_bytes());
    bytes[0x1805] = 0xe8;

    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    let res = GrooverAdapter.discover_full(&input, None);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x200);
    assert_eq!(candidates[0].config.name, "GROOVER");
    assert!(candidates[0].config.text_fun.is_some());
    assert_eq!(candidates[1].address, base + 0x1805);
    assert!(
        candidates[1]
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );
}

#[test]
fn with_snr_export_runs_green_green2_only() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x90u8; 0x3000];
    let snr = base + 0x400;
    let g2 = crate::discovery::BytePattern::must_parse(SIG_G2);
    for (i, b) in g2.bytes().iter().enumerate() {
        bytes[0x420 + i] = *b;
    }
    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    let res = GrooverAdapter.discover_full(&input, Some(snr));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x420);
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::CODEC_UTF16)
    );
    assert!(candidates[0].config.text_fun.is_some());
}

#[test]
fn filter_removes_p_l_escape_pairs() {
    let mut buf = FilterBuffer::from_bytes(b"a\\p\\lb\\p\\l");
    groover3_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"ab");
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

fn context_with_eax(value: usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.eax = value;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rax = value;
    }
    context
}

#[test]
fn text_fun_converts_halfwidth_kana_and_splits_on_pl_suffix() {
    let mut raw = vec![b'A', 0xB1, 0xCA, 0xDE, 0xCA, 0xDF];
    raw.extend_from_slice(b"\\p\\l");
    raw.push(0);

    let (pointer, guard) = map_low(&raw);
    if pointer == 0 {
        return;
    }
    let context = context_with_eax(pointer);

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    groover2_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(split, Some(1));
    let text = String::from_utf16(&buffer.as_utf16()).expect("valid utf16");
    assert_eq!(text, "Aあばぱ");

    release_low(guard);
}

#[test]
fn text_fun_keeps_text_without_pl_suffix() {
    let raw = vec![b'A', 0xB1, 0xCA, 0xDE, 0xCA, 0xDF, 0];
    let (pointer, guard) = map_low(&raw);
    if pointer == 0 {
        return;
    }
    let context = context_with_eax(pointer);

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    groover2_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(split, None);
    let text = String::from_utf16(&buffer.as_utf16()).expect("valid utf16");
    assert_eq!(text, "Aあばぱ");

    release_low(guard);
}

#[test]
fn text_fun_ignores_all_ascii_text() {
    let raw = b"Hello, world!\0".to_vec();
    let (pointer, guard) = map_low(&raw);
    if pointer == 0 {
        return;
    }
    let context = context_with_eax(pointer);

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    groover2_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert!(buffer.is_empty());
    assert_eq!(split, None);

    release_low(guard);
}

#[test]
fn text_fun_ascii_probe_only_checks_first_1500_bytes() {
    let mut raw = vec![b'a'; ALL_ASCII_PROBE_LEN];
    raw.push(0xB1);
    raw.push(0);

    let (pointer, guard) = map_low(&raw);
    if pointer == 0 {
        return;
    }
    let context = context_with_eax(pointer);

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    groover2_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert!(buffer.is_empty());

    release_low(guard);
}

#[test]
fn text_fun_returns_early_when_eax_is_zero() {
    let context = context_with_eax(0);
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    groover2_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.is_empty());
    assert_eq!(split, None);
}
