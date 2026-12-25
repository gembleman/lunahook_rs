use super::*;
use crate::engine::test_support::executable;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_uses_resource_strings() {
    let input = DetectionEvidence::new(Architecture::X64, ["Game.exe"]);
    assert_eq!(
        KincaidAdapter::new().detect(&input),
        DetectionResult::NoMatch
    );
    let resource = DetectionEvidence::new(Architecture::X64, ["Game.exe"])
        .with_resource_strings(["The Adventures of Kincaid"]);
    assert_eq!(
        KincaidAdapter::new().detect(&resource),
        DetectionResult::Match
    );
}

#[test]
fn discover_hooks_first_signature_match() {
    let mut bytes = vec![0x41u8; 0x80];
    bytes[0x20..0x20 + KINCAID_SIGNATURE.len()].copy_from_slice(&KINCAID_SIGNATURE);
    bytes[0x50..0x50 + KINCAID_SIGNATURE.len()].copy_from_slice(&KINCAID_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = KincaidAdapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1020);
    assert_eq!(candidates[0].config.name, "Kincaid");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING.union(HookType::CODEC_UTF8)
    );
    assert!(candidates[0].config.text_fun.is_some());
}

#[cfg(target_arch = "x86_64")]
#[test]
fn text_fun_emits_only_when_retaddr_is_ffffffff() {
    use crate::context::X64HookContext;

    let text: &[u8] = b"kincaid text\0";
    let stack_slot = 0xFFFF_FFFFusize;
    let mut context: X64HookContext = unsafe { std::mem::zeroed() };
    context.rax = text.as_ptr() as usize;
    context.stack = &raw const stack_slot as *mut usize;

    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_bytes(b"stale");
    kincaid_text_fun(&context, &hp, &mut buffer, &mut None);

    assert_eq!(buffer.as_bytes(), b"kincaid text");

    let normal = 0x140001234usize;
    context.stack = &raw const normal as *mut usize;
    let mut untouched = FilterBuffer::from_bytes(b"stale");
    kincaid_text_fun(&context, &hp, &mut untouched, &mut None);
    assert_eq!(untouched.as_bytes(), b"stale");
}
