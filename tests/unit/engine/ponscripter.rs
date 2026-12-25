use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_arc_nsa() {
    let a = PonscripterAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["arc.nsa"]);
    assert_eq!(a.detect(&ok), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X86, vec!["game.nsa"]);
    assert_eq!(a.detect(&miss), DetectionResult::NoMatch);
}

#[test]
fn eng_hooks_offset_on_eax() {
    let base = 0x0040_0000usize;
    let sig: Vec<u8> = [
        0x89, 0xd0, 0x8d, 0x75, 0xd8, 0x89, 0x55, 0xb4, 0x83, 0xc0, 0x01, 0x89, 0x45, 0xc0,
    ]
    .to_vec();
    let mut bytes = vec![0x90; 0x100];
    bytes[0x20..0x20 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_pons_eng(&input);
    let c = res.candidates();
    assert_eq!(c.len(), 1);

    assert_eq!(c[0].address, base + 0x20 + 11);
    let hp = c[0].config.hook_param(c[0].address).unwrap();
    assert_eq!(hp.offset, Register::Eax.reg_offset());
    assert!(hp.flags.contains(HookType::CODEC_UTF8));
    assert!(c[0].config.filter.is_some());
}

#[test]
fn jap_hooks_in_place_on_edx() {
    let base = 0x0040_0000usize;
    let sig = [
        0x8d, 0x87, 0x04, 0x00, 0x00, 0x00, 0x8b, 0x0d, 0x10, 0x00, 0x00, 0x00, 0x89, 0x55, 0xb4,
        0xc6, 0x45, 0xae, 0x00, 0x89, 0x45, 0xa4, 0x8b, 0x01, 0x8b, 0x75, 0xb4,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x40..0x40 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_pons_jap(&input);
    let c = res.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].address, base + 0x40);
    let hp = c[0].config.hook_param(c[0].address).unwrap();
    assert_eq!(hp.offset, Register::Edx.reg_offset());
}

#[test]
fn pons_hook_sentinel_walks_to_prologue() {
    let base = 0x0040_0000usize;
    let sentinel = b"CBString::Failure in (CBString";
    let mut bytes = vec![0x90; 0x400];

    bytes[0x100..0x100 + sentinel.len()].copy_from_slice(sentinel);
    bytes[0x140..0x143].copy_from_slice(&[0x55, 0x8b, 0xec]);
    bytes[0x220..0x224].copy_from_slice(&((base + 0x100) as u32).to_le_bytes());
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_pons_hook(&input);
    let c = res.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].address, base + 0x140);
    let hp = c[0].config.hook_param(c[0].address).unwrap();
    assert_eq!(hp.index, 0xc);
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
}

#[test]
fn pons_dispatch_single_xref_walks_to_push_ebp() {
    let base = 0x0040_0000usize;
    let sig = [
        0x55, 0x57, 0x56, 0x53, 0x83, 0xec, 0x10, 0x8b, 0x5c, 0x24, 0x14, 0x8b, 0x7c, 0x24, 0x18,
        0x8b, 0x74, 0x24, 0x1c, 0x85, 0xdb, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x43, 0x08,
        0x85, 0xc0, 0x89, 0x44, 0x24, 0x0c, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x43, 0x04,
        0x85, 0xc0, 0x78, 0x04, 0x8b, 0x13, 0x39, 0xd0, 0x7f, 0x02, 0x85, 0xd2, 0x7e, 0x02, 0x85,
        0xff, 0x8d, 0x76, 0x00, 0x74, 0x04, 0x89, 0xf5, 0xc1, 0xed, 0x1f,
    ];
    let mut bytes = vec![0x90; 0x400];
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);
    let dispatch = base + 0x200;

    bytes[0x80] = 0xe8;
    let rel = (dispatch as u32).wrapping_sub((base + 0x80 + 5) as u32);
    bytes[0x81..0x85].copy_from_slice(&rel.to_le_bytes());
    bytes[0x70] = 0x55;
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_pons(&input);
    let c = res.candidates();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].address, base + 0x70);
    let hp = c[0].config.hook_param(c[0].address).unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::CODEC_UTF8));
}

#[test]
fn filter_truncates_and_dedups_and_strips_hash() {
    let hp = HookParam::default();
    let mut b = FilterBuffer::from_bytes(b"abc#123456def@tail");
    ponscripter_filter(&mut b, &hp);

    assert_eq!(b.as_bytes(), b"abcdef");
}
