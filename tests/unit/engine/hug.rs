use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_seven_hud_files() {
    let adapter = HugAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "data/data1.hud",
            "data/img.hud",
            "data/mv.hud",
            "data/se.hud",
            "data/txt.hud",
            "data/vo.hud",
            "data/bgm/a.hum",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "data/data1.hud",
            "data/img.hud",
            "data/mv.hud",
            "data/se.hud",
            "data/txt.hud",
            "data/vo.hud",
        ],
    );
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn discover_resolves_push_site_to_enclosing_function() {
    let adapter = HugAdapter;
    let mut bytes = vec![0x41; 0x800];

    let sig_off = 0x100;
    for (i, b) in crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .iter()
        .enumerate()
    {
        bytes[sig_off + i] = *b;
    }

    bytes[0x40..0x45].copy_from_slice(&[0x68, 0x00, 0x01, 0x01, 0x00]);

    bytes[0x1c..0x20].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10020);
            assert!(candidates[0].config.text_fun.is_some());
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn text_fun_strips_prefix_and_carries_split() {
    let hp = HookParam {
        offset: 12,
        ..HookParam::default()
    };
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    let mut stack = [0usize; 8];
    let mut text = b"line one\x81\x40line two\0".to_vec();

    text.reserve(32);
    stack[1] = 0x3c;
    stack[2] = 7;
    stack[3] = text.as_ptr() as usize;
    context.stack = stack.as_mut_ptr();

    let mut buf = FilterBuffer::from_bytes(b"");
    let mut split = None;
    hug_text_fun(&context, &hp, &mut buf, &mut split);
    assert_eq!(split, Some(0x3c));
    assert_eq!(buf.as_bytes(), b"line oneline two");

    text[18] = b'e';
    text.extend_from_slice(b"xtended\0");
    let mut buf2 = FilterBuffer::from_bytes(b"");
    hug_text_fun(&context, &hp, &mut buf2, &mut split);
    assert_eq!(buf2.as_bytes(), b"extended");

    unsafe { context.stack.add(1).write(0x30) };
    let mut buf3 = FilterBuffer::from_bytes(b"");
    hug_text_fun(&context, &hp, &mut buf3, &mut split);
    assert!(buf3.is_empty());
}
