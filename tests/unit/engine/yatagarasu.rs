use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_is_always_nomatch_for_resource_gate() {
    let adapter = YatagarasuAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["any.exe"])),
        DetectionResult::NoMatch
    );
    assert!(adapter.is_engine_certain());
}

#[test]
fn discover_requires_both_literals_share_enclosing_function() {
    let adapter = YatagarasuAdapter;
    let mut bytes = vec![0x41; 0x800];

    bytes[0x21c..0x220].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let left = crate::discovery::BytePattern::must_parse(LEFT_LITERAL);
    for (i, b) in left.bytes().iter().enumerate() {
        bytes[0x300 + i] = *b;
    }
    let right = crate::discovery::BytePattern::must_parse(RIGHT_LITERAL);
    for (i, b) in right.bytes().iter().enumerate() {
        bytes[0x340 + i] = *b;
    }

    for (off, target) in [(0x240usize, 0x10300usize), (0x250, 0x10340)] {
        let t_le = (target as u32).to_le_bytes();
        bytes[off..off + 5].copy_from_slice(&[0x68, t_le[0], t_le[1], t_le[2], t_le[3]]);
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10220);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -16);
            assert!(param.flags.contains(HookType::NO_CONTEXT));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_nomatch_when_literals_in_different_functions() {
    let adapter = YatagarasuAdapter;
    let mut bytes = vec![0x41; 0x800];

    bytes[0x21c..0x220].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    bytes[0x31c..0x320].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let left = crate::discovery::BytePattern::must_parse(LEFT_LITERAL);
    for (i, b) in left.bytes().iter().enumerate() {
        bytes[0x300 + i] = *b;
    }
    let right = crate::discovery::BytePattern::must_parse(RIGHT_LITERAL);
    for (i, b) in right.bytes().iter().enumerate() {
        bytes[0x400 + i] = *b;
    }

    let t1 = (0x10300usize as u32).to_le_bytes();
    bytes[0x240..0x245].copy_from_slice(&[0x68, t1[0], t1[1], t1[2], t1[3]]);
    let t2 = (0x10400usize as u32).to_le_bytes();
    bytes[0x340..0x345].copy_from_slice(&[0x68, t2[0], t2[1], t2[2], t2[3]]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}

#[test]
fn filter_strips_shelf_markup() {
    use crate::filters::FilterBuffer;
    let hp = HookParam::default();
    let mut buf = FilterBuffer::from_utf16(&[
        b'<' as u16,
        b'%' as u16,
        b'x' as u16,
        b'%' as u16,
        b'>' as u16,
        b'A' as u16,
        b'<' as u16,
        b'v' as u16,
        b'o' as u16,
        b'i' as u16,
        b'c' as u16,
        b'e' as u16,
        b' ' as u16,
        b'1' as u16,
        b'>' as u16,
        b'B' as u16,
    ]);
    yatagarasu_filter(&mut buf, &hp);
    assert_eq!(buf.as_utf16(), &[b'A' as u16, b'B' as u16][..]);
}
