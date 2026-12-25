use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

const TEXTOUT: usize = 0x7f00_5566;

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_is_file_neutral_without_scan_evidence() {
    let adapter = ElfFunClubFinalAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["fanclub.exe"]);
    assert_eq!(adapter.detect(&input), DetectionResult::NoMatch);
    let x64 = DetectionEvidence::new(Architecture::X64, vec!["fanclub.exe"]);
    if let DetectionResult::Unsupported { required, .. } = adapter.detect(&x64) {
        assert_eq!(required, Architecture::X86);
    } else {
        panic!("expected Unsupported on x64");
    }
}

#[test]
fn scan_process_name_matches_exact_basename_only() {
    let adapter = ElfFunClubFinalAdapter;
    let range = ScanRange::new(0x400000, [0x90], true).unwrap();
    let matching = ScanEvidence::new(Architecture::X86, [range.clone()])
        .with_process_name(r"C:\sample\FanClub.ExE");
    assert_eq!(adapter.detect_with_scan(&matching), DetectionResult::Match);

    let directory_only = ScanEvidence::new(Architecture::X86, [range.clone()])
        .with_process_name(r"C:\fanclub\game.exe");
    assert_eq!(
        adapter.detect_with_scan(&directory_only),
        DetectionResult::NoMatch
    );

    let wrong_extension =
        ScanEvidence::new(Architecture::X86, [range]).with_process_name(r"C:\sample\fanclub.bin");
    assert_eq!(
        adapter.detect_with_scan(&wrong_extension),
        DetectionResult::NoMatch
    );
}

#[test]
fn no_export_is_no_match() {
    let adapter = ElfFunClubFinalAdapter;
    let scan = ScanEvidence::new(Architecture::X86, vec![]);
    assert_eq!(
        adapter.discover_with_export(&scan, None),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn dispatch_tail_walk_hooks_match_plus_four_on_ansi_be_char() {
    let base = 0x0040_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, TEXTOUT);

    let mut bytes = vec![0x90; 0x120];
    bytes[0x80] = 0x8b;
    bytes[0x81] = 0x0d;
    bytes[0x82..0x86].copy_from_slice(&(slot as u32).to_le_bytes());

    bytes[0x50] = 0x55;
    bytes[0x51..0x54].fill(0xcc);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = ElfFunClubFinalAdapter.discover_with_export(&input, Some(TEXTOUT));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x50 + 4);
    assert_eq!(candidates[0].config.name, "ElfFunClubFinal");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
    assert!(candidates[0].config.text_fun.is_some());
}

#[test]
fn tail_walk_without_int3_padding_is_no_match() {
    let base = 0x0040_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, TEXTOUT);
    let mut bytes = vec![0x90; 0x120];
    bytes[0x80] = 0x8b;
    bytes[0x81] = 0x0d;
    bytes[0x82..0x86].copy_from_slice(&(slot as u32).to_le_bytes());

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![header_range, range]);
    let res = ElfFunClubFinalAdapter.discover_with_export(&input, Some(TEXTOUT));
    assert_eq!(res, DiscoveryResult::NoMatch);
}

#[test]
fn text_fun_folds_split_flag_and_word_unit() {
    let hp = HookParam::default();
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    let mut stack = [0usize; 8];

    stack[2] = 0x10;

    stack[3] = 0x9381;
    context.stack = stack.as_mut_ptr();

    let mut buf = FilterBuffer::new();
    let mut split = None;
    elf_fun_club_text_fun(&context, &hp, &mut buf, &mut split);
    assert_eq!(split, Some(1));
    assert_eq!(buf.as_bytes(), &[0x81, 0x93]);
}
