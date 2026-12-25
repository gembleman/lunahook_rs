use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_nnnconfig_exe() {
    let adapter = NnnConfigAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["nnnConfig2.exe"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_follows_the_e8_call_and_probes() {
    let adapter = NnnConfigAdapter;
    let mut bytes = vec![0x41; 0x4000];

    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    bytes[0x107] = 0xe8;

    let target = 0x10000usize + 0x1200;
    let rel = target as i64 - (0x10000usize + 0x10c) as i64;
    bytes[0x108..0x10c].copy_from_slice(&(rel as u32).to_le_bytes());

    bytes[0x1200..0x1203].copy_from_slice(&[0x83, 0xec, 0x1c]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x1200);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 20);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.text_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }

    let mut bytes = vec![0x41; 0x4000];
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    bytes[0x107] = 0xe8;
    let rel = target as i64 - (0x10000usize + 0x10c) as i64;
    bytes[0x108..0x10c].copy_from_slice(&(rel as u32).to_le_bytes());
    bytes[0x1200..0x1203].copy_from_slice(&[0x90, 0x90, 0x90]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 24);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn text_fun_dedups_same_retaddr_sequence() {
    let mut buf_a = FilterBuffer::from_bytes(b"");
    let hp = HookParam {
        offset: 20,
        ..HookParam::default()
    };
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    let mut stack = [0usize; 8];

    stack[0] = 0x401234;
    let mut storage = b"hello\0".to_vec();
    stack[5] = storage.as_ptr() as usize;
    context.stack = stack.as_mut_ptr();
    let mut split = None;
    nnn_text_fun(&context, &hp, &mut buf_a, &mut split);
    assert_eq!(buf_a.as_bytes(), b"hello");

    let mut buf_b = FilterBuffer::from_bytes(b"");
    nnn_text_fun(&context, &hp, &mut buf_b, &mut split);
    assert!(buf_b.is_empty());

    storage.copy_from_slice(b"world\0");
    let mut buf_c = FilterBuffer::from_bytes(b"");
    nnn_text_fun(&context, &hp, &mut buf_c, &mut split);
    assert_eq!(buf_c.as_bytes(), b"world");
}
