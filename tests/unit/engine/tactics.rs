use super::*;

#[test]
fn r_filter_removes_control_codes() {
    let hp = HookParam::default();
    let mut buf = FilterBuffer::from_bytes(&[0x01, b'A', 0x11, b'B', 0x04]);
    tactics_r_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"AB");
}

#[test]
fn every_other_filter_drops_odd_characters() {
    let mut buf = FilterBuffer::from_bytes(b"1234");
    let mut idx = 0usize;

    tactics_char_filter_every_other(&mut buf, &mut idx);
    assert!(buf.is_empty());
    let mut buf2 = FilterBuffer::from_bytes(b"1234");
    tactics_char_filter_every_other(&mut buf2, &mut idx);

    assert_eq!(buf2.as_bytes(), b"1234");
}
