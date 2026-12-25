use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_xfl_glob() {
    let adapter = CodeXAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["game.xfl"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["game.arc"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn hook3_and_insert_codex_run_eagerly() {
    let adapter = CodeXAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    let h3 = crate::discovery::BytePattern::must_parse(HOOK3_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + h3.len()].copy_from_slice(&h3);

    let ic = crate::discovery::BytePattern::must_parse(CODECALL_SIG)
        .bytes()
        .to_vec();
    bytes[0x300..0x300 + ic.len()].copy_from_slice(&ic);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);

            assert_eq!(candidates[0].config.name, "CodeX2");
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[1].config.name, "CodeX");
            assert_eq!(candidates[1].address, 0x10000 + 0x300);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn hook_literal_resolves_push_sites_to_functions() {
    let adapter = CodeXAdapter;
    let mut bytes = vec![0x41; 0x500];

    let lit = crate::discovery::BytePattern::must_parse(HDL_LITERAL)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + lit.len()].copy_from_slice(&lit);

    bytes[0x2ec..0x2f0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    bytes[0x300] = 0x68;
    bytes[0x301..0x305].copy_from_slice(&(0x10102u32).to_le_bytes());
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].config.name, "CodeX");
            assert_eq!(candidates[0].address, 0x10000 + 0x2f0);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_handles_caret_newline_and_furigana() {
    let mut buf = FilterBuffer::from_bytes(b"^n|x[y]z");
    codex_filter(&mut buf, &HookParam::default());

    assert_eq!(buf.as_bytes(), b"xz");
}
