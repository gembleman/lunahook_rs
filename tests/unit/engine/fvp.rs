use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence, ExportSymbol, ScanEvidence, ScanRange};

#[test]
fn detect_matches_hcb() {
    let adapter = FvpAdapter;
    let input_hcb = DetectionEvidence::new(Architecture::X86, vec!["data.hcb"]);
    assert_eq!(adapter.detect(&input_hcb), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["data.bin"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);
}

#[test]
fn primary_resolves_the_sub_esp_push_ebp_dword_entry() {
    let adapter = FvpAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90; 0x400];

    code[0x80..0x84].copy_from_slice(&[0x83, 0xEC, 0x0C, 0x55]);

    let sig = [0x53, 0xEB, 0x06, 0x8D, 0x9B, 0x00, 0x00, 0x00, 0x00];
    code[0x100..0x100 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x80);
    assert_eq!(candidates[0].config.name, "EmbedFVP");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::FULL_STRING));
}

#[test]
fn fallback_hooks_lstrlen_a_with_embed_able_cleared() {
    let adapter = FvpAdapter;
    let base = 0x00400000usize;

    let mut code = vec![0x90; 0x400];
    let probe = crate::discovery::BytePattern::must_parse(FVP_FALLBACK_SIG)
        .bytes()
        .to_vec();
    code[0x100..0x100 + probe.len()].copy_from_slice(&probe);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let lstrlena = 0x76f4_1234usize;

    assert!(matches!(adapter.discover(&input), DiscoveryResult::NoMatch));

    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol::new(
            LSTRLENA_MODULE,
            LSTRLENA_SYMBOL,
            lstrlena,
        )],
    );
    let out = adapter.discover_with_exports(&input, Some(&exports));
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, lstrlena);
    assert_eq!(candidates[0].config.name, "EmbedFVP");
    let hp = candidates[0].config.hook_param(lstrlena).unwrap();

    assert!(!hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::FULL_STRING));
}

#[test]
fn fallback_probe_without_gate_or_export_is_nomatch() {
    let adapter = FvpAdapter;
    let code = vec![0x90; 0x400];
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range.clone()]);
    assert!(matches!(adapter.discover(&input), DiscoveryResult::NoMatch));

    let mut probed = vec![0x90; 0x400];
    let probe = crate::discovery::BytePattern::must_parse(FVP_FALLBACK_SIG)
        .bytes()
        .to_vec();
    probed[0x100..0x100 + probe.len()].copy_from_slice(&probe);
    let range = ScanRange::new(0x00400000, probed, true).expect("range");
    assert!(matches!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    ));
}

#[test]
fn ruby_filter_strips_the_ruby_bracket() {
    let mut buf = FilterBuffer::from_bytes(b"[base|ruby]text");
    fvp_ruby_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"rubytext");
}
