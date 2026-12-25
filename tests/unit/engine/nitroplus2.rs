use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_npk_glob() {
    let adapter = Nitroplus2Adapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["game.npk"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.npa"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_the_print_caller() {
    let adapter = Nitroplus2Adapter;
    let mut bytes = vec![0x41; 0x400];

    let lit = crate::discovery::BytePattern::must_parse(PRINT_LITERAL)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + lit.len()].copy_from_slice(&lit);

    bytes[0x110] = 0x68;
    bytes[0x111..0x115].copy_from_slice(&(0x10100u32).to_le_bytes());

    bytes[0x10e] = 0x53;
    bytes[0x10f] = 0x57;

    bytes[0x116..0x11a].copy_from_slice(&(0x55000u32).to_le_bytes());

    bytes[0x115] = 0x68;

    bytes[0x11a] = 0x8b;
    bytes[0x11b] = 0xce;
    bytes[0x11c] = 0xe8;
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
            assert!(names.contains(&"Nitroplus3"));
            assert!(
                candidates
                    .iter()
                    .any(|c| c.config.name == "Nitroplus3" && c.address == 0x55000)
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_strips_italic_markers() {
    let mut buf = FilterBuffer::from_bytes(b"a<I>b</I>c");
    print_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"abc");
}
