use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_fpk_files() {
    let adapter = CandyAdapter;
    let input_fpk = DetectionEvidence::new(Architecture::X86, vec!["root.fpk"]);
    assert_eq!(adapter.detect(&input_fpk), DetectionResult::Match);

    let input_data_fpk = DetectionEvidence::new(Architecture::X86, vec!["data/main.fpk"]);
    assert_eq!(adapter.detect(&input_data_fpk), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["data.bin"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["root.fpk"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_systemc_through_the_two_stage_scan() {
    let adapter = CandyAdapter;
    let mut code = vec![0x90; 0x10];

    let anchor_off = code.len();
    code.extend_from_slice(&[0x8a, 0x0a, 0x33, 0xc0]);
    code.extend_from_slice(&[0x90; 0x10]);
    let marker_off = code.len();
    code.extend_from_slice(&[0x80, 0xf9, 0x24, 0x57]);
    code.extend_from_slice(&[0x90; 0x20]);
    assert!(marker_off - anchor_off <= 0xff);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "SystemC");
    assert_eq!(candidates[0].address, 0x00400000 + anchor_off);
}

#[test]
fn systemc_anchor_without_the_stage_one_marker_is_not_hooked() {
    let adapter = CandyAdapter;
    let mut code = vec![0x90; 0x20];
    code.extend_from_slice(&[0x8a, 0x0a, 0x33, 0xc0]);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn systemc_anchor_outside_the_backward_window_is_not_hooked() {
    let adapter = CandyAdapter;
    let mut code = vec![0x90; 0x10];
    code.extend_from_slice(&[0x8a, 0x0a, 0x33, 0xc0]);
    code.extend_from_slice(&[0x90; 0x110]);
    code.extend_from_slice(&[0x80, 0xf9, 0x24, 0x57]);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn candy3_picks_the_extraction_from_the_function_head_byte() {
    let adapter = CandyAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x400];
    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    code[0x100] = 0x55;

    code[0x110..0x113].copy_from_slice(&[0x3c, 0x24, 0x75]);
    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range.clone()]));
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "candy3");
    assert_eq!(candidates[0].address, base + 0x100);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);

    let mut code = vec![0x41; 0x400];
    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    code[0x100] = 0x56;
    code[0x10f..0x113].copy_from_slice(&[0x83, 0xf9, 0x24, 0x75]);
    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -8);
}

#[test]
fn candy3_skips_heads_that_are_neither_push_ebp_nor_push_esi() {
    let adapter = CandyAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x400];
    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    code[0x100] = 0x53;
    code[0x110..0x113].copy_from_slice(&[0x3c, 0x24, 0x75]);
    let range = ScanRange::new(base, code, true).expect("range");
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_falls_back_to_willowsoft_when_insert_candy_hook_finds_nothing() {
    let adapter = CandyAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41u8; 0x400];
    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    code[0x110..0x12a].copy_from_slice(&[
        0xA1, 0x11, 0x22, 0x33, 0x44, 0x89, 0x45, 0xF8, 0x83, 0x7D, 0xF8, 0x10, 0x74, 0x05, 0x83,
        0x7D, 0xF8, 0x18, 0x74, 0x05, 0x83, 0x7D, 0xF8, 0x20, 0x74, 0x05,
    ]);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config, HookConfig::candy_willowsoft());
}

#[test]
fn discover_prefers_insert_candy_hook_over_willowsoft() {
    let adapter = CandyAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90u8; 0x10];
    let anchor_off = code.len();
    code.extend_from_slice(&[0x8a, 0x0a, 0x33, 0xc0]);
    code.extend_from_slice(&[0x90; 0x10]);
    code.extend_from_slice(&[0x80, 0xf9, 0x24, 0x57]);
    code.resize(0x400, 0x41);
    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    code[0x110..0x12a].copy_from_slice(&[
        0xA1, 0x11, 0x22, 0x33, 0x44, 0x89, 0x45, 0xF8, 0x83, 0x7D, 0xF8, 0x10, 0x74, 0x05, 0x83,
        0x7D, 0xF8, 0x18, 0x74, 0x05, 0x83, 0x7D, 0xF8, 0x20, 0x74, 0x05,
    ]);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "SystemC");
    assert_eq!(candidates[0].address, base + anchor_off);
}

#[test]
fn discover_is_no_match_when_neither_candy_hook_nor_willowsoft_are_found() {
    let adapter = CandyAdapter;
    let base = 0x00400000usize;
    let code = vec![0x41u8; 0x400];
    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn system_c_sharp_3_hooks_one_byte_into_the_cc_prologue() {
    let adapter = CandyAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90; 0x10];
    let sig_off = code.len();
    code.extend_from_slice(&[
        0xCC, 0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0x11, 0x22, 0x33, 0x44, 0x64, 0xA1, 0x00, 0x00,
        0x00, 0x00, 0x50, 0x83, 0xEC, 0x74, 0x53, 0x56, 0x57,
    ]);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let candidates = adapter.discover(&input).candidates().to_vec();
    let seh: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "SystemC#3")
        .collect();
    assert_eq!(seh.len(), 1);
    assert_eq!(seh[0].address, base + sig_off + 1);
    let hp = seh[0].config.hook_param(seh[0].address).unwrap();
    assert_eq!(hp.offset, 16);
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
}
