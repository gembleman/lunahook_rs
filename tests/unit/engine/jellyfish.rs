use super::*;
use crate::engine::{ScanEvidence, ScanRange};

#[test]
fn discover_emits_referenced_funcstart_variant() {
    let adapter = JellyfishAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x500];

    let head = [0x55, 0x8B, 0xEC];
    bytes[0x100..0x103].copy_from_slice(&head);
    let s2 = [0x68, 0xB0, 0x04, 0x00, 0x00, 0x68, 0x40, 0x06, 0x00, 0x00];
    bytes[0x108..0x108 + s2.len()].copy_from_slice(&s2);
    bytes[0x110..0x110 + s2.len()].copy_from_slice(&s2);

    let s3 = [
        0x03, 0xD0, 0x81, 0xFA, 0xE0, 0x01, 0x00, 0x00, 0x0F, 0x8F, 0x11, 0x22, 0x33, 0x44,
    ];
    bytes[0x200..0x200 + s3.len()].copy_from_slice(&s3);

    for b in &mut bytes[0x1BC..0x1C0] {
        *b = 0x90;
    }
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let names: Vec<&str> = res.candidates().iter().map(|c| c.config.name).collect();
    assert!(names.contains(&"Jellyfish"));
    assert!(names.contains(&"Jellyfish3"));
    assert!(res.candidates().iter().any(|c| c.config.text_fun.is_some()));
}

#[test]
fn filter_turns_escapes_into_newlines() {
    let mut b = FilterBuffer::from_bytes(b"a\\nb");
    jellyfish_filter(&mut b, &HookParam::default());
    assert_eq!(b.as_bytes(), b"a\nb");
    let mut b2 = FilterBuffer::from_bytes(b"x\\qy");
    jellyfish_filter(&mut b2, &HookParam::default());
    assert_eq!(b2.as_bytes(), b"x");
    let mut b3 = FilterBuffer::from_bytes(b"\\O");
    jellyfish_filter(&mut b3, &HookParam::default());
    assert!(b3.is_empty());
}

#[test]
fn filter_removes_original_garbage_sequences() {
    let mut buffer = FilterBuffer::from_bytes(&[b'a', 0x81, 0xa4, b'b', 0x81, 0x40, b'c']);

    jellyfish_filter(&mut buffer, &HookParam::default());

    assert_eq!(buffer.as_bytes(), b"abc");
}

#[test]
fn filter_clears_a_two_byte_result() {
    let mut buffer = FilterBuffer::from_bytes(&[0x81, 0xa4]);

    jellyfish_filter(&mut buffer, &HookParam::default());

    assert!(buffer.is_empty());
}

#[test]
fn filter_removes_a_complete_escape_command() {
    let mut buffer = FilterBuffer::from_bytes(br"left\command!right");

    jellyfish_filter(&mut buffer, &HookParam::default());

    assert_eq!(buffer.as_bytes(), b"left!right");
}
