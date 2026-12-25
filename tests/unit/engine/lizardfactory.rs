use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_archive_file() {
    let adapter = LizardFactoryAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["archive"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(adapter.detect(&miss), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn discover_resolves_first_match_to_enclosing_function() {
    let adapter = LizardFactoryAdapter;
    let mut bytes = vec![0x41; 0x400];

    let sig = crate::discovery::BytePattern::must_parse(SIG);
    bytes[0x21c..0x220].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[0x220 + i] = *b;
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
            assert_eq!(param.offset, 4);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::DATA_INDIRECT));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_nomatch_without_signature() {
    let adapter = LizardFactoryAdapter;
    let bytes = vec![0x41; 0x100];
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert!(matches!(out, DiscoveryResult::NoMatch));
}

#[test]
fn filter_deduplicates_suffix_lines_and_strips_crlf() {
    use crate::filters::FilterBuffer;
    let hp = HookParam::default();

    let mut first =
        FilterBuffer::from_bytes(&[0x82, 0x5e, 0x01, 0x82, 0xa0, 0x0d, 0x0a, 0x82, 0xc4]);
    lizardfilter(&mut first, &hp);
    assert_eq!(
        first.as_bytes(),
        &[0x82, 0x5e, 0x01, 0x82, 0xa0, 0x82, 0xc4]
    );

    let mut dup = FilterBuffer::from_bytes(&[0x82, 0xa0, 0x82, 0xc4]);
    lizardfilter(&mut dup, &hp);
    assert!(dup.as_bytes().is_empty());

    let mut third = FilterBuffer::from_bytes(&[0x83, 0x43, 0x01, 0x82, 0xb7]);
    lizardfilter(&mut third, &hp);
    assert_eq!(third.as_bytes(), &[0x83, 0x43, 0x01, 0x82, 0xb7]);
}
