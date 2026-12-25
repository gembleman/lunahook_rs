use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::HookParam;

const SIG: [u8; 19] = [
    0x66, 0x8b, 0x01, 0xf7, 0xdd, 0x1b, 0xed, 0x83, 0xc5, 0x02, 0xd1, 0xeb, 0x0f, 0xaf, 0xdd, 0x66,
    0x3d, 0x81, 0x93,
];

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_all_five_arc_files() {
    let adapter = Aisystem6Adapter;
    let ok = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "script.arc",
            "sequence.arc",
            "mask.arc",
            "bitmap.arc",
            "flag0000",
        ],
    );
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let partial = DetectionEvidence::new(
        Architecture::X86,
        vec!["script.arc", "sequence.arc", "mask.arc", "bitmap.arc"],
    );
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    let wrong = DetectionEvidence::new(
        Architecture::X64,
        vec![
            "script.arc",
            "sequence.arc",
            "mask.arc",
            "bitmap.arc",
            "flag0000",
        ],
    );
    if let DetectionResult::Unsupported { required, .. } = adapter.detect(&wrong) {
        assert_eq!(required, Architecture::X86);
    } else {
        panic!("expected Unsupported on x64");
    }
}

#[test]
fn sig_enclosing_single_xref_chain_resolves_caller_stack1() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41; 0x2000];

    bytes[0xfc..0x100].copy_from_slice(&[0xcc; 4]);
    bytes[0x100..0x100 + SIG.len()].copy_from_slice(&SIG);
    let enclosing_abs = base + 0x100;

    let call_abs = base + 0x800;
    bytes[0x800] = 0xe8;
    let rel = (enclosing_abs as u32).wrapping_sub((call_abs + 5) as u32);
    bytes[0x801..0x805].copy_from_slice(&rel.to_le_bytes());

    bytes[0x7ec..0x7f0].copy_from_slice(&[0xcc; 4]);
    bytes[0x1800] = 0xe8;
    let rel2 = (enclosing_abs as u32).wrapping_sub((base + 0x1800 + 5) as u32);
    bytes[0x1801..0x1805].copy_from_slice(&rel2.to_le_bytes());

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = Aisystem6Adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, base + 0x7f0);
    assert_eq!(candidates[0].config.name, "Aisystem6");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn two_xrefs_in_window_is_no_match() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x41; 0x2000];
    bytes[0xfc..0x100].copy_from_slice(&[0xcc; 4]);
    bytes[0x100..0x100 + SIG.len()].copy_from_slice(&SIG);
    let enclosing_abs = base + 0x100;

    for off in [0x800usize, 0x900usize] {
        let call_abs = base + off;
        bytes[off] = 0xe8;
        let rel = (enclosing_abs as u32).wrapping_sub((call_abs + 5) as u32);
        bytes[off + 1..off + 5].copy_from_slice(&rel.to_le_bytes());
    }
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(Aisystem6Adapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn filter_replaces_line_mark_pair() {
    let hp = HookParam::default();
    let mut buf = FilterBuffer::from_bytes(b"a\x81\x93b");
    aisystem6_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"a\nb");
}
