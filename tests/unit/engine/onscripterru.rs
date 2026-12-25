use super::*;
use crate::engine::{ScanEvidence, ScanRange};

#[test]
fn discover_emits_both_variants() {
    let adapter = ONScripterruAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let s1 = [0x90, 0x55, 0x57, 0x31, 0xED, 0x56, 0x53, 0x83, 0xEC, 0x3C];
    let s2 = [
        0x0F, 0xB6, 0x04, 0x18, 0x89, 0x74, 0x24, 0x04, 0x43, 0x89, 0x44, 0x24, 0x08,
    ];
    bytes[0x100..0x100 + s1.len()].copy_from_slice(&s1);
    bytes[0x200..0x200 + s2.len()].copy_from_slice(&s2);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let mut addrs: Vec<usize> = res.candidates().iter().map(|c| c.address).collect();
    addrs.sort_unstable();
    assert_eq!(addrs, vec![base + 0x101, base + 0x200]);
    assert!(
        res.candidates()
            .iter()
            .any(|c| c.config.split.is_some() && c.config.filter.is_some())
    );
}

#[test]
fn filter1_rejects_colon_or_brace_leading_lines() {
    let mut b = FilterBuffer::from_bytes(b":start");
    onscripterru1_filter(&mut b, &HookParam::default());
    assert!(b.is_empty());
    let mut b2 = FilterBuffer::from_bytes(b"a{b}");
    onscripterru1_filter(&mut b2, &HookParam::default());
    assert!(b2.is_empty());
}

#[test]
fn filter1_strips_control_codes() {
    let mut b = FilterBuffer::from_bytes(b"{n}{c:name:}x{c:e:}y{n}");
    onscripterru1_filter(&mut b, &HookParam::default());

    assert_eq!(b.as_bytes(), b" xy ");
}

#[test]
fn filter2_keeps_text_between_backticks() {
    let mut b = FilterBuffer::from_bytes(b"a`hello`b");
    onscripterru2_filter(&mut b, &HookParam::default());
    assert_eq!(b.as_bytes(), b"hello");

    let mut b2 = FilterBuffer::from_bytes(b"a`hello");
    onscripterru2_filter(&mut b2, &HookParam::default());
    assert_eq!(b2.as_bytes(), b"a`hello");
}
