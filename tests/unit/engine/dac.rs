use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_dpk() {
    let adapter = DacAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["a.dpk"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let bad = DetectionEvidence::new(Architecture::X86, vec!["a.dat"]);
    assert_eq!(adapter.detect(&bad), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn attach1_wins_short_circuit_over_attach2() {
    let adapter = DacAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x1c..0x20].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    bytes[0x200..0x215].copy_from_slice(&[
        0x80, 0x3F, 0x60, 0x75, 0x02, 0x80, 0x7F, 0x01, 0x23, 0x75, 0x03, 0x6A, 0x60, 0x6A, 0x60,
        0x57, 0xE8, 0, 0, 0, 0,
    ]);

    bytes[0x300..0x30e].copy_from_slice(&[
        0x66, 0x81, 0x01, 0x84, 0xAA, 0x74, 0x07, 0x66, 0x81, 0x02, 0x84, 0x9F, 0x75, 0x0B,
    ]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10020);
            assert_eq!(candidates[0].config.name, "DAC");
            assert!(candidates[0].config.text_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn attach2_runs_when_attach1_finds_nothing() {
    let adapter = DacAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x100] = 0x55;
    bytes[0x101] = 0x8b;
    bytes[0x102] = 0xec;
    bytes[0x200..0x20e].copy_from_slice(&[
        0x66, 0x81, 0x01, 0x84, 0xAA, 0x74, 0x07, 0x66, 0x81, 0x02, 0x84, 0x9F, 0x75, 0x0B,
    ]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10100);
            assert_eq!(candidates[0].config.name, "DAC2");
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
fn dac_text_fun_first_line_and_strip() {
    let hp = HookParam {
        offset: 8,
        ..HookParam::default()
    };
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    let mut stack = [0usize; 8];
    let mut storage = b"line one\nline two\0".to_vec();
    storage.reserve(32);
    stack[0] = 0x501111;
    stack[2] = storage.as_ptr() as usize;
    context.stack = stack.as_mut_ptr();

    let mut buf = FilterBuffer::from_bytes(b"");
    let mut split = None;
    dac_text_fun(&context, &hp, &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"line one");

    let mut buf2 = FilterBuffer::from_bytes(b"");
    dac_text_fun(&context, &hp, &mut buf2, &mut split);
    assert!(buf2.is_empty());

    storage.clear();
    storage.extend_from_slice(b"`#`{$$lines}next\r\n\0");
    let mut buf3 = FilterBuffer::from_bytes(b"");
    dac_text_fun(&context, &hp, &mut buf3, &mut split);
    assert_eq!(buf3.as_bytes(), b"next");
}

#[test]
fn dac2_text_fun_incremental_prefix_strip() {
    let hp = HookParam {
        offset: 24,
        ..HookParam::default()
    };
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    let mut stack = [0usize; 8];
    let mut storage = b"prefix\0".to_vec();
    storage.reserve(32);
    stack[0] = 0x502222;
    stack[6] = storage.as_ptr() as usize;
    context.stack = stack.as_mut_ptr();

    let mut buf = FilterBuffer::from_bytes(b"");
    let mut split = None;
    dac2_text_fun(&context, &hp, &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"prefix");

    storage[6] = b'!';
    storage.push(0);
    let mut buf2 = FilterBuffer::from_bytes(b"");
    dac2_text_fun(&context, &hp, &mut buf2, &mut split);
    assert_eq!(buf2.as_bytes(), b"!");

    storage.clear();
    storage.extend_from_slice(b"other\0");
    let mut buf3 = FilterBuffer::from_bytes(b"");
    dac2_text_fun(&context, &hp, &mut buf3, &mut split);
    assert_eq!(buf3.as_bytes(), b"other");
}
