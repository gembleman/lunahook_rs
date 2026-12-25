use super::*;
use crate::engine::{ScanEvidence, ScanRange};

#[test]
fn discover_2_resolves_enclosing_function() {
    let adapter = TeethingRingAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x500];

    for b in &mut bytes[0x0f0..0x100] {
        *b = 0xcc;
    }
    let sig = [
        0x8B, 0x4E, 0x18, 0x83, 0xF9, 0x10, 0x53, 0x8D, 0x5E, 0x04, 0x72, 0x04, 0x8B, 0x13, 0xEB,
        0x02, 0x8B, 0xD3, 0x83, 0xF9, 0x10, 0x72, 0x04, 0x8B, 0x0B, 0xEB, 0x02,
    ];
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "TeethingRing");
    assert!(candidates[0].config.text_fun.is_some());
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn filter_removes_control_codes() {
    let mut b = FilterBuffer::from_bytes(b"S\x81\x40#Fa#<x>bc");

    teething_ring2_filter(&mut b, &HookParam::default());
    assert_eq!(b.as_bytes(), b"S\x81\x40abc".to_vec());
    let mut ascii = FilterBuffer::from_bytes(b"pure ascii");
    teething_ring2_filter(&mut ascii, &HookParam::default());
    assert!(ascii.is_empty());
}
