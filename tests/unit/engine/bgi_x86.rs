use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_bgi_archives() {
    let input = DetectionEvidence::new(Architecture::X86, ["bgi.arc"]);
    assert_eq!(Bgi32Adapter.detect(&input), DetectionResult::Match);

    let input_sys = DetectionEvidence::new(Architecture::X86, ["sysgrp.arc"]);
    assert_eq!(Bgi32Adapter.detect(&input_sys), DetectionResult::Match);
}

#[test]
fn detect_rejects_missing_file_or_x64() {
    let empty = DetectionEvidence::new(Architecture::X86, ["data.bin"]);
    assert_eq!(Bgi32Adapter.detect(&empty), DetectionResult::NoMatch);

    let x64 = DetectionEvidence::new(Architecture::X64, ["bgi.arc"]);
    assert_wrong_arch(
        Bgi32Adapter.detect(&x64),
        Architecture::X86,
        Architecture::X64,
    );
}

#[test]
fn discover_strategy1_matches_cmp_reg_ffff() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x2000];

    bytes[0x10fc..0x1100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);

    bytes[0x1120..0x1125].copy_from_slice(&[0x3d, 0xff, 0xff, 0x00, 0x00]);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1100);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 12);
    assert_eq!(hp.flags, HookType::CODEC_ANSI_BE | HookType::USING_SPLIT);
}

#[test]
fn discover_search1_locates_seh_entry() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x2000];

    bytes[0x100..0x102].copy_from_slice(&[0x6a, 0xff]);

    bytes[0x110..0x112].copy_from_slice(&[0x81, 0xec]);

    let sig1 = [
        0x0f, 0xaf, 0xcb, 0xf7, 0xe9, 0xc1, 0xfa, 0x05, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f, 0x03, 0xd0,
        0x8b, 0xfa, 0x85, 0xff,
    ];
    bytes[0x180..0x180 + sig1.len()].copy_from_slice(&sig1);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config, HookConfig::embed_bgi_type1());

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 12);
    assert_eq!(hp.split, 32);
    assert!(hp.text_fun.is_some());
    assert_eq!(
        hp.flags,
        HookType::USING_STRING
            | HookType::USING_SPLIT
            | HookType::EMBED_ABLE
            | HookType::EMBED_DYNA_SJIS
            | HookType::NO_CONTEXT
    );
}

#[test]
fn bgi4_hook2_hooks_the_singleton_xref_plus_five() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x2000];

    bytes[0xffc..0x1000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let sig = crate::discovery::BytePattern::must_parse(BGI4_2_SIG)
        .bytes()
        .to_vec();
    bytes[0x1020..0x1020 + sig.len()].copy_from_slice(&sig);

    let site = 0x1400usize;
    bytes[site] = 0xe8;
    let rel = (((base + 0x1000) as isize).wrapping_sub(base as isize + site as isize + 5)) as u32;
    bytes[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + site + 5);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(candidates[0].config.name, "BGI");
    assert_eq!(hp.offset, -8);
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
}

#[test]
fn bgi4_hook2_requires_a_single_xref() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x2000];
    bytes[0xffc..0x1000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig = crate::discovery::BytePattern::must_parse(BGI4_2_SIG)
        .bytes()
        .to_vec();
    bytes[0x1020..0x1020 + sig.len()].copy_from_slice(&sig);

    for site in [0x1400usize, 0x1500usize] {
        bytes[site] = 0xe8;
        let rel =
            (((base + 0x1000) as isize).wrapping_sub(base as isize + site as isize + 5)) as u32;
        bytes[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
    }

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        Bgi32Adapter.discover(&input),
        super::DiscoveryResult::NoMatch
    );
}

#[test]
fn bgi4_hook1_hooks_the_codepage_switch_function() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x2000];
    bytes[0xffc..0x1000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig = crate::discovery::BytePattern::must_parse(BGI4_1_SIG)
        .bytes()
        .to_vec();
    bytes[0x1020..0x1020 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1000);
    assert_eq!(candidates[0].config.name, "BGI4");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
    assert!(hp.flags.contains(HookType::CODEC_UTF16));
}

#[test]
fn embed_bgi_picks_text_index_from_the_delta() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x800];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    bytes[0x100] = 0x55;

    let sig = crate::discovery::BytePattern::must_parse(TAYUTAMA_SIG)
        .bytes()
        .to_vec();
    bytes[0x120..0x120 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();
    let embed: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "EmbedBGI")
        .collect();
    assert_eq!(embed.len(), 1);
    assert_eq!(embed[0].address, base + 0x100);
    assert_eq!(embed[0].config, HookConfig::embed_bgi_type3(2));
    let hp = embed[0].config.hook_param(embed[0].address).unwrap();
    assert_eq!(hp.offset, 8);
    assert_eq!(hp.split, 32);
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn embed_bgi_preserves_marker_and_newline_at_the_selected_stack_slot() {
    let origin = b"\x04source\n\0";
    let mut slots = [0usize; 4];
    slots[3] = origin.as_ptr() as usize;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    let write = bgi_embed_callback(&HookConfig::embed_bgi(3), &context, b"translated\0")
        .expect("embed result");
    let expected_slot = slots.as_mut_ptr() as usize + 3 * std::mem::size_of::<usize>();
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"\x04translated\n\0".to_vec(),
        }]
    );
}

#[test]
fn bgi5_resolves_through_the_glyph_slot_and_gate() {
    let base = 0x00400000usize;
    let glyph = 0x7ff8_1234usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let mut bytes = vec![0x41; 0x2000];

    bytes[0x1900] = 0xff;
    bytes[0x1901] = 0x15;
    bytes[0x1902..0x1906].copy_from_slice(&(slot as u32).to_le_bytes());

    bytes[0x18bc..0x18c0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    bytes[0x197c..0x1980].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let gate = crate::discovery::BytePattern::must_parse(VERYOLD_GATE_SIG)
        .bytes()
        .to_vec();
    bytes[0x19d0..0x19d0 + gate.len()].copy_from_slice(&gate);
    bytes[0x1a00] = 0xe8;
    let rel = (((base + 0x18c0) as isize).wrapping_sub(base as isize + 0x1a00 + 5)) as u32;
    bytes[0x1a01..0x1a05].copy_from_slice(&rel.to_le_bytes());

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = Bgi32Adapter.discover_with_glyph_slot(&input, Some(glyph));
    let candidates = res.candidates();
    let bgi5: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "BGI5")
        .collect();
    assert_eq!(bgi5.len(), 1);
    assert_eq!(bgi5[0].address, base + 0x1980);
    let hp = bgi5[0].config.hook_param(bgi5[0].address).unwrap();
    assert_eq!(hp.offset, 8);
    assert_eq!(hp.split, 4);
}

#[test]
fn bgi5_mov_fallback_resolves_through_the_glyph_slot() {
    let base = 0x00400000usize;
    let glyph = 0x7ff8_1234usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let mut bytes = vec![0x41; 0x2000];

    bytes[0x1900] = 0x8b;
    bytes[0x1901] = 0x0d;
    bytes[0x1902..0x1906].copy_from_slice(&(slot as u32).to_le_bytes());

    bytes[0x18bc..0x18c0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    bytes[0x197c..0x1980].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let gate = crate::discovery::BytePattern::must_parse(VERYOLD_GATE_SIG)
        .bytes()
        .to_vec();
    bytes[0x19d0..0x19d0 + gate.len()].copy_from_slice(&gate);
    bytes[0x1a00] = 0xe8;
    let rel = (((base + 0x18c0) as isize).wrapping_sub(base as isize + 0x1a00 + 5)) as u32;
    bytes[0x1a01..0x1a05].copy_from_slice(&rel.to_le_bytes());

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = Bgi32Adapter.discover_with_glyph_slot(&input, Some(glyph));
    let candidates = res.candidates();
    let bgi5: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "BGI5")
        .collect();
    assert_eq!(bgi5.len(), 1);
    assert_eq!(bgi5[0].address, base + 0x1980);
}

#[test]
fn bgi5_requires_a_single_xref_zero_matches() {
    let base = 0x00400000usize;
    let glyph = 0x7ff8_1234usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let mut bytes = vec![0x41; 0x2000];

    bytes[0x1900] = 0xff;
    bytes[0x1901] = 0x15;
    bytes[0x1902..0x1906].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[0x18bc..0x18c0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = Bgi32Adapter.discover_with_glyph_slot(&input, Some(glyph));
    assert_eq!(res, super::DiscoveryResult::NoMatch);
}

#[test]
fn bgi5_requires_a_single_xref_two_matches() {
    let base = 0x00400000usize;
    let glyph = 0x7ff8_1234usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let mut bytes = vec![0x41; 0x2000];

    bytes[0x1900] = 0xff;
    bytes[0x1901] = 0x15;
    bytes[0x1902..0x1906].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[0x18bc..0x18c0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    for site in [0x1a00usize, 0x1b00usize] {
        bytes[site] = 0xe8;
        let rel =
            (((base + 0x18c0) as isize).wrapping_sub(base as isize + site as isize + 5)) as u32;
        bytes[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
    }

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = Bgi32Adapter.discover_with_glyph_slot(&input, Some(glyph));
    assert_eq!(res, super::DiscoveryResult::NoMatch);
}

#[test]
fn bgi5_gate_signature_must_be_within_0x40_before_the_xref() {
    let base = 0x00400000usize;
    let glyph = 0x7ff8_1234usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let mut bytes = vec![0x41; 0x2000];

    bytes[0x1900] = 0xff;
    bytes[0x1901] = 0x15;
    bytes[0x1902..0x1906].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[0x18bc..0x18c0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    bytes[0x197c..0x1980].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let gate = crate::discovery::BytePattern::must_parse(VERYOLD_GATE_SIG)
        .bytes()
        .to_vec();
    bytes[0x19b0..0x19b0 + gate.len()].copy_from_slice(&gate);

    bytes[0x1a00] = 0xe8;
    let rel = (((base + 0x18c0) as isize).wrapping_sub(base as isize + 0x1a00 + 5)) as u32;
    bytes[0x1a01..0x1a05].copy_from_slice(&rel.to_le_bytes());

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = Bgi32Adapter.discover_with_glyph_slot(&input, Some(glyph));
    assert_eq!(res, super::DiscoveryResult::NoMatch);
}

#[test]
fn bgi5_is_not_attempted_when_an_earlier_strategy_already_matched() {
    let base = 0x00400000usize;
    let glyph = 0x7ff8_1234usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph);
    let mut bytes = vec![0x41; 0x2000];

    bytes[0x10fc..0x1100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes[0x1120..0x1125].copy_from_slice(&[0x3d, 0xff, 0xff, 0x00, 0x00]);

    bytes[0x1900] = 0xff;
    bytes[0x1901] = 0x15;
    bytes[0x1902..0x1906].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[0x18bc..0x18c0].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    bytes[0x197c..0x1980].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let gate = crate::discovery::BytePattern::must_parse(VERYOLD_GATE_SIG)
        .bytes()
        .to_vec();
    bytes[0x19d0..0x19d0 + gate.len()].copy_from_slice(&gate);
    bytes[0x1a00] = 0xe8;
    let rel = (((base + 0x18c0) as isize).wrapping_sub(base as isize + 0x1a00 + 5)) as u32;
    bytes[0x1a01..0x1a05].copy_from_slice(&rel.to_le_bytes());

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = Bgi32Adapter.discover_with_glyph_slot(&input, Some(glyph));
    let candidates = res.candidates();

    let bgi5: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "BGI5")
        .collect();
    assert!(
        bgi5.is_empty(),
        "BGI1이 성공했으면 veryold는 시도되지 않아야 한다"
    );
    assert!(candidates.iter().any(|c| c.config == HookConfig::bgi1()));
}

#[test]
fn bgi4_success_yields_no_other_candidates() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x2000];

    bytes[0xffc..0x1000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let sig = crate::discovery::BytePattern::must_parse(BGI4_2_SIG)
        .bytes()
        .to_vec();
    bytes[0x1020..0x1020 + sig.len()].copy_from_slice(&sig);

    let site = 0x1400usize;
    bytes[site] = 0xe8;
    let rel = (((base + 0x1000) as isize).wrapping_sub(base as isize + site as isize + 5)) as u32;
    bytes[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());

    bytes[0x1800..0x1802].copy_from_slice(&[0x6a, 0xff]);
    bytes[0x1810..0x1812].copy_from_slice(&[0x81, 0xec]);
    let sig1 = crate::discovery::BytePattern::must_parse(SEARCH1_SIG)
        .bytes()
        .to_vec();
    bytes[0x1880..0x1880 + sig1.len()].copy_from_slice(&sig1);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + site + 5);
    assert_eq!(candidates[0].config, HookConfig::bgi4_2());
}

#[test]
fn bgi2_tayutama_wins_over_search2_when_both_match() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x800];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    bytes[0x100] = 0x55;
    let tayutama = crate::discovery::BytePattern::must_parse(TAYUTAMA_SIG)
        .bytes()
        .to_vec();
    bytes[0x120..0x120 + tayutama.len()].copy_from_slice(&tayutama);

    let search2_offset = 0x300usize;
    bytes[search2_offset - 0xB1] = 0x55;
    let search2 = crate::discovery::BytePattern::must_parse(SEARCH2_SIG)
        .bytes()
        .to_vec();
    bytes[search2_offset..search2_offset + search2.len()].copy_from_slice(&search2);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();
    let embed: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "EmbedBGI")
        .collect();

    assert_eq!(embed.len(), 1);
    assert_eq!(embed[0].address, base + 0x100);
}

#[test]
fn bgi1_first_match_only_across_two_ranges() {
    let base1 = 0x00400000usize;
    let base2 = 0x00500000usize;

    let mut bytes1 = vec![0x00; 0x2000];
    bytes1[0x10fc..0x1100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes1[0x1120..0x1125].copy_from_slice(&[0x3d, 0xff, 0xff, 0x00, 0x00]);

    let mut bytes2 = vec![0x00; 0x2000];
    bytes2[0x10fc..0x1100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes2[0x1120..0x1125].copy_from_slice(&[0x3d, 0xff, 0xff, 0x00, 0x00]);

    let range1 = ScanRange::new(base1, bytes1, true).unwrap();
    let range2 = ScanRange::new(base2, bytes2, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range1, range2]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base1 + 0x1100);
    assert_eq!(candidates[0].config, HookConfig::bgi1());
}

#[test]
fn bgi4_hook2_wins_even_when_hook1_signature_sits_in_an_earlier_range() {
    let base1 = 0x00400000usize;
    let base2 = 0x00500000usize;

    let mut bytes1 = vec![0x41u8; 0x2000];
    bytes1[0xffc..0x1000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig41 = crate::discovery::BytePattern::must_parse(BGI4_1_SIG)
        .bytes()
        .to_vec();
    bytes1[0x1020..0x1020 + sig41.len()].copy_from_slice(&sig41);

    let mut bytes2 = vec![0x41u8; 0x2000];
    bytes2[0xffc..0x1000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig42 = crate::discovery::BytePattern::must_parse(BGI4_2_SIG)
        .bytes()
        .to_vec();
    bytes2[0x1020..0x1020 + sig42.len()].copy_from_slice(&sig42);
    let site = 0x1400usize;
    bytes2[site] = 0xe8;
    let rel = (((base2 + 0x1000) as isize).wrapping_sub(base2 as isize + site as isize + 5)) as u32;
    bytes2[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());

    let range1 = ScanRange::new(base1, bytes1, true).unwrap();
    let range2 = ScanRange::new(base2, bytes2, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range1, range2]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base2 + site + 5);
    assert_eq!(candidates[0].config, HookConfig::bgi4_2());
}

#[test]
fn bgi4_hook2_stops_at_first_match_and_does_not_retry_a_later_valid_match() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41u8; 0x3000];

    bytes[0xffc..0x1000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig42 = crate::discovery::BytePattern::must_parse(BGI4_2_SIG)
        .bytes()
        .to_vec();
    bytes[0x1020..0x1020 + sig42.len()].copy_from_slice(&sig42);

    bytes[0x1ffc..0x2000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    bytes[0x2020..0x2020 + sig42.len()].copy_from_slice(&sig42);
    let site2 = 0x2400usize;
    bytes[site2] = 0xe8;
    let rel2 = (((base + 0x2000) as isize).wrapping_sub(base as isize + site2 as isize + 5)) as u32;
    bytes[site2 + 1..site2 + 5].copy_from_slice(&rel2.to_le_bytes());

    bytes[0x27fc..0x2800].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig41 = crate::discovery::BytePattern::must_parse(BGI4_1_SIG)
        .bytes()
        .to_vec();
    bytes[0x2820..0x2820 + sig41.len()].copy_from_slice(&sig41);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x2800);
    assert_eq!(candidates[0].config, HookConfig::bgi4_1());
}

#[test]
fn bgi1_finds_a_match_within_the_first_page_of_a_non_base_executable_range() {
    let text_base = 0x00401000usize;
    let header_base = text_base - 0x1000;
    let header_range = ScanRange::new(header_base, vec![0x00; 0x10], false).unwrap();

    let mut bytes = vec![0x00; 0x2000];
    bytes[0xfc..0x100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes[0x120..0x125].copy_from_slice(&[0x3d, 0xff, 0xff, 0x00, 0x00]);

    let text_range = ScanRange::new(text_base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, text_range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, text_base + 0x100);
    assert_eq!(candidates[0].config, HookConfig::bgi1());
}

#[test]
fn bgi1_index_advance_follows_the_original_chained_semantics() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x00; 0x2000];
    bytes[0x10fc..0x1100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes[0x1100..0x1106].copy_from_slice(&[0x3d, 0x3d, 0xff, 0xff, 0x00, 0x00]);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        Bgi32Adapter.discover(&input),
        super::DiscoveryResult::NoMatch
    );
}

#[test]
fn bgi2_tayutama_stops_at_first_match_and_does_not_retry_a_later_valid_match() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41u8; 0x2000];

    let tayutama = crate::discovery::BytePattern::must_parse(TAYUTAMA_SIG)
        .bytes()
        .to_vec();
    bytes[0x1000..0x1000 + tayutama.len()].copy_from_slice(&tayutama);

    bytes[0x18fc..0x1900].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    bytes[0x1900] = 0x55;
    bytes[0x1920..0x1920 + tayutama.len()].copy_from_slice(&tayutama);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        Bgi32Adapter.discover(&input),
        super::DiscoveryResult::NoMatch
    );
}

#[test]
fn bgi2_search3_stops_at_first_match_and_does_not_retry_a_later_valid_match() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41u8; 0x2000];

    let search3 = crate::discovery::BytePattern::must_parse(SEARCH3_SIG)
        .bytes()
        .to_vec();
    bytes[0x1000..0x1000 + search3.len()].copy_from_slice(&search3);

    bytes[0x1900 - 0xBE] = 0x55;
    bytes[0x1900..0x1900 + search3.len()].copy_from_slice(&search3);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        Bgi32Adapter.discover(&input),
        super::DiscoveryResult::NoMatch
    );
}

#[test]
fn bgi2_search2_stops_at_first_match_and_does_not_retry_a_later_valid_match() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41u8; 0x2000];

    let search2 = crate::discovery::BytePattern::must_parse(SEARCH2_SIG)
        .bytes()
        .to_vec();
    bytes[0x1000..0x1000 + search2.len()].copy_from_slice(&search2);

    bytes[0x1900 - 0xB1] = 0x55;
    bytes[0x1900..0x1900 + search2.len()].copy_from_slice(&search2);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        Bgi32Adapter.discover(&input),
        super::DiscoveryResult::NoMatch
    );
}

#[test]
fn bgi2_search1_stops_at_first_match_and_does_not_retry_a_later_valid_match() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41u8; 0x2000];

    let search1 = crate::discovery::BytePattern::must_parse(SEARCH1_SIG)
        .bytes()
        .to_vec();
    bytes[0x1000..0x1000 + search1.len()].copy_from_slice(&search1);

    bytes[0x18f0] = 0x81;
    bytes[0x18f1] = 0xec;
    bytes[0x1900..0x1900 + search1.len()].copy_from_slice(&search1);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        Bgi32Adapter.discover(&input),
        super::DiscoveryResult::NoMatch
    );
}

#[test]
fn bgi2_search3_installs_type3_hook_before() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41u8; 0x2000];

    let search3 = crate::discovery::BytePattern::must_parse(SEARCH3_SIG)
        .bytes()
        .to_vec();
    bytes[0x1000 - 0xBE] = 0x55;
    bytes[0x1000..0x1000 + search3.len()].copy_from_slice(&search3);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config, HookConfig::embed_bgi_type3(2));
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.text_fun.is_some());
}

#[test]
fn bgi2_search2_installs_type2_hook_before() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x41u8; 0x2000];

    let search2 = crate::discovery::BytePattern::must_parse(SEARCH2_SIG)
        .bytes()
        .to_vec();
    bytes[0x1000 - 0xB1] = 0x55;
    bytes[0x1000..0x1000 + search2.len()].copy_from_slice(&search2);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Bgi32Adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config, HookConfig::embed_bgi_type2());
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.text_fun.is_some());
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn stack_context(slots: &mut [usize]) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();
    context
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn hook_before_emits_nothing_for_null_or_empty_text() {
    let mut slots = [0usize; 16];
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type1_arg3(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.is_empty());
    assert_eq!(split, None);

    let empty = b"\0";
    let mut slots = [0usize; 16];
    slots[3] = empty.as_ptr() as usize;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type1_arg3(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.is_empty());
    assert_eq!(split, None);
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn hook_before_type1_role_cases() {
    let text = b"type1 text\0";

    let mut slots = [0usize; 16];
    slots[3] = text.as_ptr() as usize;
    slots[4] = 1;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type1_arg3(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"type1 text");
    assert_eq!(split, Some(1));

    let mut slots = [0usize; 16];
    slots[3] = text.as_ptr() as usize;
    slots[4] = 0;
    slots[12] = 0x00ff_ffff;
    slots[9] = 1;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type1_arg3(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"type1 text");
    assert_eq!(split, Some(2));

    let mut slots = [0usize; 16];
    slots[3] = text.as_ptr() as usize;
    slots[4] = 0;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type1_arg3(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"type1 text");
    assert_eq!(split, None);
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn hook_before_type2_role_cases() {
    let text = b"type2 text\0";

    let retaddr_bytes: [u8; 8] = [0, 0, 0, 0x00, 0x00, 0, 0, 0];
    let mut slots = [0usize; 16];
    slots[0] = retaddr_bytes.as_ptr() as usize;
    slots[3] = text.as_ptr() as usize;
    slots[4] = 1;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type2_arg3(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(1));

    let retaddr_bytes: [u8; 8] = [0, 0, 0, 0x83, 0x7d, 0, 0, 0];
    let mut slots = [0usize; 16];
    slots[0] = retaddr_bytes.as_ptr() as usize;
    slots[3] = text.as_ptr() as usize;
    slots[4] = 1;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type2_arg3(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"type2 text");
    assert_eq!(split, None);

    let mut slots = [0usize; 16];
    slots[3] = text.as_ptr() as usize;
    slots[4] = 0;
    slots[12] = 0x00ff_ffff;
    slots[9] = 2;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type2_arg3(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(2));
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn hook_before_type3_role_cases() {
    let text = b"type3 text\0";

    let retaddr_bytes: [u8; 10] = [0, 0, 0, 0, 0, 0, 0, 0, 0xcc, 0xcc];
    let mut slots = [0usize; 16];
    slots[0] = retaddr_bytes.as_ptr() as usize;
    slots[2] = text.as_ptr() as usize;
    slots[3] = 1;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type3_arg2(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"type3 text");
    assert_eq!(split, Some(1));

    let retaddr_bytes: [u8; 10] = [0; 10];
    let mut slots = [0usize; 16];
    slots[0] = retaddr_bytes.as_ptr() as usize;
    slots[2] = text.as_ptr() as usize;
    slots[3] = 1;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type3_arg2(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, None);

    let mut slots = [0usize; 16];
    slots[2] = text.as_ptr() as usize;
    slots[3] = 0;
    slots[10] = 0x00ff_ffff;
    slots[7] = 1;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type3_arg2(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(2));

    let mut slots = [0usize; 16];
    slots[2] = text.as_ptr() as usize;
    slots[3] = 0;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type3_arg2(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, Some(2));

    let mut slots = [0usize; 16];
    slots[2] = text.as_ptr() as usize;
    slots[3] = 0;
    slots[10] = 5;
    let context = stack_context(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    bgi_hook_before_type3_arg2(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(split, None);
}

#[test]
fn bgi_embed_filter_strips_ruby_newline_and_markers() {
    let mut buf = FilterBuffer::from_bytes(b"a<rb>xy</r>b\x04c\n");
    bgi_embed_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"axybc");
}
