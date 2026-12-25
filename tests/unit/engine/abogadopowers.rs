use super::*;
use crate::engine::ScanEvidence;
use crate::engine::test_support::detection;

#[test]
fn detect_requires_all_four_extensions() {
    let adapter = AbogadoPowersAdapter;
    assert_eq!(
        adapter.detect(&detection(&["a.dsk", "b.pal", "c.pft", "d.fnt"])),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(&["a.dsk", "b.pal", "c.pft"])),
        DetectionResult::NoMatch
    );
}

#[test]
fn discover_records_the_absolute_load_target() {
    let adapter = AbogadoPowersAdapter;
    let mut code = vec![0x90u8; 0x28];
    let sig: [u8; 24] = [
        0xa1, 0x78, 0x56, 0x34, 0x12, 0x33, 0xc9, 0x8a, 0x08, 0x85, 0xc9, 0x0f, 0x84, 0x00, 0x00,
        0x00, 0x00, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x85, 0xc0,
    ];
    code[8..8 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x401000, code, true).unwrap();
    let result = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let DiscoveryResult::Found(candidates) = result else {
        panic!("expected candidates");
    };
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x401000 + 8);
    assert_eq!(candidates[0].config.name, "AbogadoPowers");
    assert_eq!(TEXT_GLOBAL.load(Ordering::Relaxed), 0x12345678);
}

#[test]
fn filter_clears_underscore_and_empty_buffers() {
    let mut buffer = FilterBuffer::from_bytes(b"_keep");
    abogadopowers_filter(&mut buffer, &HookParam::default());
    assert!(buffer.is_empty());
    let mut buffer = FilterBuffer::from_bytes(b"ok");
    abogadopowers_filter(&mut buffer, &HookParam::default());
    assert!(!buffer.is_empty());
}
