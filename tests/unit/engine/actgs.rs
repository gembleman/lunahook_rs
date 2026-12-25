use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_never_fires_for_resource_string_gate() {
    let adapter = ActgsAdapter;
    let any = DetectionEvidence::new(Architecture::X86, vec!["anything.bin"]);
    assert_eq!(adapter.detect(&any), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_funcstart() {
    let adapter = ActgsAdapter;
    let base = 0x00400000usize;
    let entry = base + 0x300;
    let mut bytes = vec![0x41; 0x400];
    bytes[entry - base..entry - base + 3].copy_from_slice(&[0x55, 0x8b, 0xec]);
    let sig = [
        0x0F, 0xBE, 0xD0, 0x83, 0xFA, 0x20, 0x74, 0x10, 0x83, 0xFA, 0x09, 0x75, 0x10,
    ];
    let sig_off = entry - base + 0x40;
    bytes[sig_off..sig_off + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, entry);
    assert_eq!(candidates[0].config.name, "ACTGS");
    assert!(candidates[0].config.filter.is_some());
}
