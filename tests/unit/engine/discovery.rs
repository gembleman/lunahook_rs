use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_files() {
    let adapter = DiscoveryAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "BG.PD", "CG.PD", "CHIP.PD", "SE.PB", "STAND.PD", "VOICE.PB", "a.ID",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["BG.PD"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_raw_match_address() {
    let adapter = DiscoveryAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0x83, 0x7B, 0xF8, 0x17, 0x75, 0x10, 0x68, 0xFF, 0x00, 0x00, 0x00, 0x68, 0xFF, 0x00, 0x00,
        0x00, 0x68, 0xFF, 0x00, 0x00, 0x00, 0xE8,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00400000 + off);
    assert_eq!(candidates[0].config.name, "DISCOVERY");
    assert!(candidates[0].config.text_fun.is_some());
}

#[test]
fn discovery2_hooks_the_backward_probe_and_feeds_the_strptr() {
    let adapter = DiscoveryAdapter;
    let mut code = vec![0x90; 0x400];

    let probe = crate::discovery::BytePattern::must_parse(DISCOVERY2_PROBE_SIG)
        .bytes()
        .to_vec();
    code[0x2c0..0x2c0 + probe.len()].copy_from_slice(&probe);

    code[0x300..0x30b].copy_from_slice(&[
        0x8b, 0x86, 0x28, 0xf6, 0x50, 0x00, 0x3d, 0x81, 0x40, 0x00, 0x00,
    ]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x00400000 + 0x2c0);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(candidates[0].config.name, "DISCOVERY");
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(candidates[0].config.text_fun.is_some());

    assert_eq!(
        DISCOVERY2_STRPTR.load(std::sync::atomic::Ordering::Relaxed),
        0x50f628
    );
}

#[test]
fn discovery2_skips_hits_without_a_backward_probe() {
    let adapter = DiscoveryAdapter;
    let mut code = vec![0x90; 0x400];

    code[0x200..0x20b].copy_from_slice(&[
        0x8b, 0x86, 0x28, 0xf6, 0x50, 0x00, 0x3d, 0x81, 0x40, 0x00, 0x00,
    ]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert_eq!(out.candidates().len(), 0);
}

#[test]
fn discovery1_wins_over_discovery2_when_present() {
    let adapter = DiscoveryAdapter;
    let mut code = vec![0x90; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    code[0x80..0x80 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);

    assert!(candidates[0].config.text_fun.is_some());
}
