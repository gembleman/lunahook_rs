use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_the_custom_file_all_or_gall_dat() {
    let adapter = AilAdapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "t.wa",
            "Gall1.da",
            "Pall.da",
            "vall.da",
            "sall.sn",
            "help/x.ht",
        ],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);

    let gall_dat = DetectionEvidence::new(Architecture::X86, vec!["Gall.dat"]);
    assert_eq!(adapter.detect(&gall_dat), DetectionResult::Match);

    let partial = DetectionEvidence::new(
        Architecture::X86,
        vec!["t.wa", "Gall1.da", "Pall.da", "vall.da", "sall.sn"],
    );
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_reverse_probes_the_90_90_83_ec_tail_plus_two() {
    let adapter = AilAdapter;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x80..0x84].copy_from_slice(PROLOGUE_TAIL);
    let sig = crate::discovery::BytePattern::must_parse(DISPATCHER_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x82);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.codepage, 932);
            assert_eq!(param.offset, 12);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
