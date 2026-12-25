use super::*;
use crate::engine::{ScanEvidence, ScanRange};

#[test]
fn discover_follows_string_to_push_to_function() {
    let adapter = SplushwaveAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x500];

    let cid: &[u8] = b"CID_%s\0";
    bytes[0x300..0x300 + cid.len()].copy_from_slice(cid);

    let string_addr = (base + 0x300) as u32;
    let push_at = 0x200usize;
    bytes[push_at] = 0x68;
    bytes[push_at + 1..push_at + 5].copy_from_slice(&string_addr.to_le_bytes());

    for b in &mut bytes[0x0f0..0x100] {
        *b = 0x90;
    }
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "splushwave");
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn filter_drops_hash_lines_and_brackets() {
    let mut b = FilterBuffer::from_bytes(b"#BGM:FADE_OUT");
    splushwave_filter(&mut b, &HookParam::default());
    assert!(b.is_empty());
    let mut b2 = FilterBuffer::from_bytes(b"a[VID_1]b");
    splushwave_filter(&mut b2, &HookParam::default());
    assert_eq!(b2.as_bytes(), b"ab");
}
