use super::*;
use crate::engine::{ScanEvidence, ScanRange};

#[test]
fn discover_steps_back_to_funcstart() {
    let adapter = RanselAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let head = [0x55, 0x8B, 0xEC];
    bytes[0x100..0x103].copy_from_slice(&head);
    let sig = [
        0x90, 0x90, 0x68, 0x2E, 0x10, 0x00, 0x00, 0x90, 0xE8, 0x00, 0x00, 0x00, 0x00,
    ];
    bytes[0x110..0x110 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "ransel");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Esi)
    );
}
