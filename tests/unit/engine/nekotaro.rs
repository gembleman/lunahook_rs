use super::*;

#[test]
fn filter_strips_control_codes() {
    let mut buffer = FilterBuffer::from_bytes(b"a@nb\x87\x52c@x3d@C2e@P1f@c42g");
    nekotaro_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"a\nb!?cdefg");
}

#[test]
fn filter_keeps_a_full_width_space_before_a_letter() {
    let mut buffer = FilterBuffer::from_bytes(b"\x81\x40n\x81\x40x1@x1");
    buffer.set_shiftjis(true);
    nekotaro_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"\x81\x40n\x81\x40x1");
}
