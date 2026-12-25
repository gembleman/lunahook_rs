use super::*;
#[cfg(target_arch = "x86_64")]
use crate::engine::config::{EmbedOp, Register};
use crate::engine::test_support::executable;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_rio_and_chip_arcs() {
    let adapter = WillPlusAdapter::new();
    let both = DetectionEvidence::new(Architecture::X64, ["Rio.arc", "Chip1.arc"]);
    assert_eq!(adapter.detect(&both), DetectionResult::Match);
    let one_only = DetectionEvidence::new(Architecture::X64, ["Rio.arc"]);
    assert_eq!(adapter.detect(&one_only), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn discover_prefers_first_signature_then_falls_back() {
    let mut bytes = vec![0x41u8; 0x100];
    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    bytes[0x20..0x20 + WILLPLUS_SIGNATURE_1.len()].copy_from_slice(&WILLPLUS_SIGNATURE_1);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);
    let candidates = WillPlusAdapter::new()
        .discover(&input)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1010);
    assert_eq!(candidates[0].config.name, "WillPlus_2.1.0");

    let mut bytes2 = vec![0x41u8; 0x100];
    bytes2[0x0c] = 0xc3;
    bytes2[0x0d] = 0xcc;
    bytes2[0x0e] = 0xcc;
    bytes2[0x0f] = 0xcc;
    bytes2[0x20..0x20 + WILLPLUS_SIGNATURE_2.len()].copy_from_slice(&WILLPLUS_SIGNATURE_2);
    let input2 = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes2)]);
    let candidates2 = WillPlusAdapter::new()
        .discover(&input2)
        .candidates()
        .to_vec();
    assert_eq!(candidates2.len(), 1);
    assert_eq!(candidates2[0].address, 0x1010);
}

#[test]
fn filter_applies_all_four_regex_passes() {
    let hp = HookParam::new(0);

    let wide: Vec<u16> = "\\n　前{A:名}%B後{C;D}話".encode_utf16().collect();
    let mut buffer = FilterBuffer::from_utf16(&wide);
    willplus_filter(&mut buffer, &hp);
    let out = String::from_utf16_lossy(&buffer.as_utf16());
    assert_eq!(out, "前A後C話");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn text_fun_emits_only_for_mode_0x10_or_0x14() {
    use crate::context::X64HookContext;

    let text: &[u16] = &['W' as u16, 'P' as u16, 0];
    let mut context: X64HookContext = unsafe { std::mem::zeroed() };
    context.rdx = text.as_ptr() as usize;

    let hp = HookParam::new(0);

    context.r8 = 0x10;
    let mut buffer = FilterBuffer::from_bytes(b"stale");
    willplus_text_fun(&context, &hp, &mut buffer, &mut None);
    assert_eq!(buffer.as_utf16(), vec!['W' as u16, 'P' as u16]);

    context.r8 = 0x14;
    let mut buffer2 = FilterBuffer::from_bytes(b"stale");
    willplus_text_fun(&context, &hp, &mut buffer2, &mut None);
    assert_eq!(buffer2.as_utf16(), vec!['W' as u16, 'P' as u16]);

    context.r8 = 0x01;
    let mut buffer3 = FilterBuffer::from_bytes(b"stale");
    willplus_text_fun(&context, &hp, &mut buffer3, &mut None);
    assert_eq!(buffer3.as_bytes(), b"stale");
}

#[cfg(target_arch = "x86_64")]
#[test]
fn embed_preserves_control_tokens_via_prefixappendfix() {
    use crate::context::X64HookContext;

    let origin: Vec<u16> = "%N%Whello%P".encode_utf16().chain([0]).collect();
    let mut context: X64HookContext = unsafe { std::mem::zeroed() };
    context.rdx = origin.as_ptr() as usize;

    let translated_units: Vec<u16> = "world".encode_utf16().collect();
    let mut translated = Vec::new();
    for unit in &translated_units {
        translated.extend_from_slice(&unit.to_le_bytes());
    }
    translated.extend_from_slice(&[0, 0]);

    let write = willplus_embed_callback(&HookConfig::willplus(), &context, &translated)
        .expect("embed result");

    let expected: Vec<u16> = "%N%Wworld%P".encode_utf16().chain([0]).collect();
    let mut expected_bytes = Vec::new();
    for unit in &expected {
        expected_bytes.extend_from_slice(&unit.to_le_bytes());
    }

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Rdx,
            buffer: expected_bytes,
        }]
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn embed_skips_when_rdx_is_null() {
    use crate::context::X64HookContext;

    let context: X64HookContext = unsafe { std::mem::zeroed() };
    assert!(willplus_embed_callback(&HookConfig::willplus(), &context, b"\0\0").is_none());
}
