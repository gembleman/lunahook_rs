use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_five_gate_files() {
    let adapter = MixwillSoftAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec![
                "r2/r2.exe",
                "dat/snd0.arc",
                "dat/res0.arc",
                "dat/tex0.arc",
                "dat/txt0.arc",
            ]
        )),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["r2/r2.exe"]
        )),
        DetectionResult::NoMatch
    );
}

#[test]
fn signature_hooks_match_plus_24_on_eax() {
    let adapter = MixwillSoftAdapter;
    let mut bytes = vec![0x90; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100 + HOOK_OFFSET);
            assert_eq!(candidates[0].config.name, "MixwillSoft");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -8);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn filter_drops_trailing_slash() {
    let mut buffer = FilterBuffer::from_bytes(b"data/");
    mixwillsoft_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"data");
    let mut unchanged = FilterBuffer::from_bytes(b"data");
    mixwillsoft_filter(&mut unchanged, &HookParam::default());
    assert_eq!(unchanged.as_bytes(), b"data");
}
