use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_four_arc() {
    let adapter = GastroAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["BMPDATA.ARC", "MIDDATA.ARC", "SCRDATA.ARC", "SYSDATA.ARC"],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["BMPDATA.ARC"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn attach_function2_runs_first_and_hooks_the_enclosing_function() {
    let adapter = GastroAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x800];

    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let sig2 = crate::discovery::BytePattern::must_parse(SIG2)
        .bytes()
        .to_vec();
    code[0x110..0x110 + sig2.len()].copy_from_slice(&sig2);

    for site in [0x300usize, 0x400usize, 0x500usize] {
        code[site] = 0xe8;
        let target = base + 0x110;
        let rel = (target as isize - (base as isize + site as isize + 5)) as i32;
        code[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
    }
    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "GASTRO");
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::EMBED_DYNA_SJIS)
    );
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 8);
}

#[test]
fn attach_function2_requires_exactly_three_xrefs() {
    let adapter = GastroAdapter;
    let base = 0x00400000usize;

    let mut code = vec![0x41; 0x800];
    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig2 = crate::discovery::BytePattern::must_parse(SIG2)
        .bytes()
        .to_vec();
    code[0x110..0x110 + sig2.len()].copy_from_slice(&sig2);
    for site in [0x300usize, 0x400usize] {
        code[site] = 0xe8;
        let target = base + 0x110;
        let rel = (target as isize - (base as isize + site as isize + 5)) as i32;
        code[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
    }
    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert_eq!(out.candidates().len(), 0);
}

#[test]
fn attach_function1_falls_back_to_the_raw_match_address() {
    let adapter = GastroAdapter;
    let mut code = vec![0x90; 0x20];
    let sig = [
        0x8B, 0x4C, 0x24, 0x0C, 0x57, 0x85, 0xC9, 0x74, 0x10, 0x56, 0x53, 0x8B, 0xD9, 0x8B, 0x74,
        0x10,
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
    assert_eq!(candidates[0].config.name, "GASTRO");
    assert!(
        !candidates[0]
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE)
    );
}

#[test]
fn filter_strips_hash_spans_and_backslash_c() {
    let mut b = FilterBuffer::from_bytes(b"a#x#b\\c");
    gastro_filter(&mut b, &HookParam::default());
    assert_eq!(b.as_bytes(), b"ab");
}
