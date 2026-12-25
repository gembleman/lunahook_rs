use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_ze_data_bin() {
    let adapter = ZeroEscapeAdapter;

    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["ze999_data*.bin"]
        )),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(Architecture::X86, vec!["game.exe"])),
        DetectionResult::NoMatch
    );

    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["ze999_data.bin"]
        )),
        DetectionResult::NoMatch
    );
    assert!(adapter.is_engine_certain());
}

#[test]
fn ze2_anchor_finds_wide_literal_push_site_enclosing() {
    let adapter = ZeroEscapeAdapter;
    let mut bytes = vec![0x41; 0x800];

    bytes[0x21c..0x220].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let literal = crate::discovery::BytePattern::must_parse(LITERAL);
    for (i, b) in literal.bytes().iter().enumerate() {
        bytes[0x300 + i] = *b;
    }

    let lit_le = (0x10300usize as u32).to_le_bytes();
    bytes[0x240..0x245].copy_from_slice(&[0x68, lit_le[0], lit_le[1], lit_le[2], lit_le[3]]);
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
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::CODEC_UTF8));
            assert!(param.flags.contains(HookType::FULL_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn ze1_hooks_sprintf_prologue_in_place() {
    let adapter = ZeroEscapeAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG);
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[0x160 + i] = *b;
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10160);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 12);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn ze2_filter_alternates_and_strips_fragments() {
    use crate::filters::FilterBuffer;
    let hp = HookParam::default();
    let mut first = FilterBuffer::from_bytes(b"a[1]b<c>d");
    ze2_filter(&mut first, &hp);
    assert_eq!(first.as_bytes(), b"abd");
    let mut second = FilterBuffer::from_bytes(b"x[2]y");
    ze2_filter(&mut second, &hp);
    assert!(second.as_bytes().is_empty());
}

#[test]
fn discover_nomatch_without_any_literal() {
    let adapter = ZeroEscapeAdapter;
    let bytes = vec![0x41; 0x100];
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}
