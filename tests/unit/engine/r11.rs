use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::filters::FilterBuffer;

#[test]
fn detect_matches_any_file_afs() {
    let adapter = R11Adapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["FILE/voice.afs"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["data.afs"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_collects_maintext_and_choice() {
    let adapter = R11Adapter;
    let mut bytes = vec![0x41; 0x600];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let main = crate::discovery::BytePattern::must_parse(MAIN_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + main.len()].copy_from_slice(&main);

    bytes[0x2ee..0x2f1].copy_from_slice(&[0xcc, 0xcc, 0x53]);
    let choice = crate::discovery::BytePattern::must_parse(CHOICE_SIG)
        .bytes()
        .to_vec();
    bytes[0x300..0x300 + choice.len()].copy_from_slice(&choice);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            let mut addrs: Vec<usize> = candidates.iter().map(|c| c.address).collect();
            addrs.sort_unstable();
            assert_eq!(addrs, vec![0x10000 + 0x100, 0x10000 + 0x2f0]);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_strips_controls_and_ruby() {
    let mut buf = FilterBuffer::from_bytes(b"|x[y]%XSab%ZZ{a:b}C");
    r11_filter(&mut buf, &HookParam::default());

    assert_eq!(buf.as_bytes(), b"|x[y]aC");
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn embed_preserves_control_tokens_and_expands_spaces() {
    let origin = b"%N%Whello%P\0";
    let mut slots = [0usize; 2];
    slots[1] = origin.as_ptr() as usize;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    let write = r11_embed(&context, b"translated text\0").expect("embed result");
    let expected_slot = slots.as_mut_ptr() as usize + std::mem::size_of::<usize>();
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"%N%Wtranslated\x81\x40\x81\x40text%P\0".to_vec(),
        }]
    );
}

#[test]
fn main_config_has_engine_embed_callback() {
    assert!(HookConfig::r11_main().embed_fun().is_some());
    assert!(HookConfig::r11_choice().embed_fun().is_none());
}
