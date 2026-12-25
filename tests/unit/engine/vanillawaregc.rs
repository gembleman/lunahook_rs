use super::*;
use crate::engine::ScanEvidence;
use crate::engine::test_support::{assert_discover_wrong_arch, detection, evidence};
use std::sync::Mutex;

static VANILLAWARE_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn detect_requires_dolphin_exe() {
    let adapter = VanillawareGcAdapter;
    assert_eq!(
        adapter.detect(&detection(&["Dolphin.exe"])),
        DetectionResult::Match
    );

    assert_eq!(
        adapter.detect(&detection(&["dolphin.exe"])),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(&["pcsx2.exe"])),
        DetectionResult::NoMatch
    );
}

#[test]
fn discover_hooks_the_movzx_and_records_the_disp32() {
    let _guard = VANILLAWARE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let adapter = VanillawareGcAdapter;

    let mut code = vec![0xcc; 0x40];
    let sig = [
        0x83u8, 0xc4, 0x04, 0xeb, 0x11, 0x8b, 0xc1, 0x81, 0xe0, 0xff, 0xff, 0xff, 0x3f, 0x0f, 0xb6,
        0x80, 0x00, 0x00, 0x08, 0x10, 0x66, 0x90, 0x81, 0xc6, 0x01, 0x00, 0x00, 0x00,
    ];
    code[0x40 - sig.len()..].copy_from_slice(&sig);
    code.extend_from_slice(&[0xcc; 8]);
    let range = ScanRange::new(0x16000000, code, true).unwrap();
    let result = adapter.discover(&evidence(vec![range]));
    let DiscoveryResult::Found(candidates) = result else {
        panic!("expected candidates");
    };
    assert_eq!(candidates.len(), 1);
    let base = 0x16000000 + 0x40 - sig.len();
    assert_eq!(candidates[0].address, base + ADDR_OFFSET);
    assert_eq!(candidates[0].config.name, "Vanillaware GC");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING | HookType::NO_CONTEXT
    );

    assert_eq!(
        USER_VALUE.load(std::sync::atomic::Ordering::Relaxed),
        0x1008_0000
    );
}

#[test]
fn x64_is_unsupported_and_no_match_without_the_signature() {
    let adapter = VanillawareGcAdapter;
    let empty = ScanRange::new(0x1000000, vec![0x90; 0x100], true).unwrap();
    assert_eq!(
        adapter.discover(&evidence(vec![empty])),
        DiscoveryResult::NoMatch
    );
    let x64 = ScanEvidence::new(Architecture::X64, Vec::new());
    assert_discover_wrong_arch(adapter.discover(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn text_fun_dedupes_by_pointer_and_filters_garbage() {
    let _guard = VANILLAWARE_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    assert!(vanillaware_garbage(b"1.2/3 A"));
    assert!(!vanillaware_garbage(&[0x82, 0xa0, 0x82, 0xa2]));

    assert!(vanillaware_garbage(b"abc\x00123"));
    assert!(!vanillaware_garbage(b"abc\x01"));

    USER_VALUE.store(0, std::sync::atomic::Ordering::Relaxed);
    *LAST_TEXT.lock().unwrap() = None;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.eax = 0;
        context.ecx = 7;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rax = 0;
        context.rcx = 7;
    }
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    vanillaware_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert!(buffer.is_empty());
}
