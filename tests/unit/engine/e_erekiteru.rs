use super::*;
use crate::context::HookContext;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use std::sync::{Mutex, MutexGuard};

static OFFSETS_LOCK: Mutex<()> = Mutex::new(());

fn offsets_guard() -> MutexGuard<'static, ()> {
    OFFSETS_LOCK.lock().expect("offsets lock poisoned")
}

fn context_with_ecx(value: usize) -> HookContext {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.ecx = value;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = value;
    }
    context
}

#[test]
fn detect_requires_hmc_dll_and_pkk() {
    let _guard = offsets_guard();
    let adapter = ErekiteruAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["hmc.dll", "a.pkk"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["hmc.dll"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_enclosing_function_and_offsets() {
    let _guard = offsets_guard();
    let adapter = ErekiteruAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x11c..0x120].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x180..0x180 + sig.len()].copy_from_slice(&sig);

    let mut len_bytes = vec![0x8B, 0x85];
    len_bytes.extend_from_slice(&0x40i32.to_le_bytes());
    bytes[0x140..0x146].copy_from_slice(&len_bytes);
    bytes[0x160..0x164].copy_from_slice(&[0x8A, 0x44, 0x29, 0x0C]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10120);
            assert_eq!(candidates[0].config.name, "e_Erekiteru");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.text_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_missing_subpatterns_is_no_match() {
    let _guard = offsets_guard();
    let adapter = ErekiteruAdapter;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x11c..0x120].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x180..0x180 + sig.len()].copy_from_slice(&sig);

    bytes[0x140..0x146].copy_from_slice(&[0x8B, 0x85, 0x40, 0x00, 0x00, 0x00]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn text_fun_emits_only_the_grown_tail() {
    let _guard = offsets_guard();

    LENGTH_OFFSET.store(16, Ordering::Relaxed);
    STR_OFFSET.store(24, Ordering::Relaxed);

    let mut root = [0u8; 128];
    let tail: &[u8] = b"AAAA\x82\xa0BBBBBB\x82\xa2\x82\xa4CCCC\x82\xa6";
    root[16..20].copy_from_slice(&(tail.len() as u32).to_le_bytes());
    root[24..24 + tail.len()].copy_from_slice(tail);

    let mk_ctx = context_with_ecx;

    let mut buffer = FilterBuffer::new();
    e_erekiteru_text_fun(
        &mk_ctx(root.as_ptr() as usize),
        &HookParam::default(),
        &mut buffer,
        &mut None,
    );
    assert_eq!(
        buffer.as_bytes(),
        b"AAAA\x82\xa0BBBBBB\x82\xa2\x82\xa4CCCC\x82\xa6"
    );

    let mut buffer2 = FilterBuffer::new();
    e_erekiteru_text_fun(
        &mk_ctx(root.as_ptr() as usize),
        &HookParam::default(),
        &mut buffer2,
        &mut None,
    );
    assert!(buffer2.is_empty());
}
