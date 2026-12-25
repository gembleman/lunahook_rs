use super::*;

#[test]
fn the_slot_count_falls_back_and_is_capped() {
    assert_eq!(probe_slots(0), DEFAULT_PROBE_SLOTS);
    assert_eq!(probe_slots(4), 4);
    assert_eq!(probe_slots(MAX_PROBE_SLOTS), MAX_PROBE_SLOTS);
    assert_eq!(probe_slots(MAX_PROBE_SLOTS + 1), MAX_PROBE_SLOTS);
}

#[test]
fn the_slot_count_and_depth_share_one_value() {
    let packed = pack_probe_options(24, 8);
    assert_eq!(probe_slots(packed), 24);
    assert_eq!(probe_depth(packed), 8);

    assert_eq!(probe_depth(0), DEFAULT_PROBE_DEPTH);
    assert_eq!(probe_depth(pack_probe_options(4, 0)), DEFAULT_PROBE_DEPTH);
    assert_eq!(
        probe_depth(pack_probe_options(4, MAX_PROBE_DEPTH + 1)),
        MAX_PROBE_DEPTH
    );
    assert_eq!(probe_slots(pack_probe_options(0, 8)), DEFAULT_PROBE_SLOTS);
}

#[test]
fn a_depth_shows_the_fields_behind_a_pointer() {
    let object = [0x11u32, 0x22, 0x33, 0x44];
    let address = object.as_ptr() as usize;
    assert_eq!(slot_text(address, 1), format!("{address:x}>11"));
    assert_eq!(slot_text(address, 3), format!("{address:x}>11,22,33"));
}

#[test]
fn a_readable_slot_shows_what_it_points_at() {
    let pointed = 0x1234_5678u32;
    let address = (&raw const pointed) as usize;
    assert_eq!(slot_text(address, 1), format!("{address:x}>12345678"));
    assert_eq!(slot_text(1, 1), "1");
}

#[cfg(target_arch = "x86")]
#[test]
fn the_probe_line_carries_the_requested_slots() {
    let mut stack = [0usize; 4];
    stack[0] = 0xdead_0000;
    stack[1] = 0xbeef_0001;
    stack[2] = 0xfeed_0002;
    stack[3] = 0x0bad_0003;

    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    context.esi = 0x4142_4344;

    let hp = HookParam {
        user_value: 3,
        ..HookParam::default()
    };
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    probe_text_fun(&context, &hp, &mut buffer, &mut split);

    let units = buffer.as_utf16();
    let line = String::from_utf16_lossy(&units);
    assert!(line.contains("esi=41424344"), "{line}");
    assert!(line.contains("s0=dead0000"), "{line}");
    assert!(line.contains("s2=feed0002"), "{line}");
    assert!(!line.contains("s3="), "요청한 슬롯 수까지만 찍는다: {line}");
}

#[test]
fn a_slot_pointing_at_wide_text_shows_a_preview() {
    let text: Vec<u16> = "陰院です\0".encode_utf16().collect();
    let text_addr = text.as_ptr() as usize;
    assert!(slot_text(text_addr, 1).contains("~陰院です"));

    let indirect = text_addr;
    let holder = (&raw const indirect) as usize;
    let followed = crate::engine::safe_read::usize(holder).and_then(wide_preview);
    assert_eq!(followed.as_deref(), Some("陰院です"));
    if wide_preview(holder).is_none() {
        assert!(slot_text(holder, 1).contains("~陰院です"));
    }
}

#[test]
fn a_slot_that_is_not_text_shows_no_preview() {
    let ascii: Vec<u16> = "loopers_scenario\0".encode_utf16().collect();
    assert!(wide_preview(ascii.as_ptr() as usize).is_none());

    let control: Vec<u16> = [0x9662, 0x0001, 0x0000].to_vec();
    assert!(wide_preview(control.as_ptr() as usize).is_none());

    let single: Vec<u16> = [0x9662, 0x0000].to_vec();
    assert!(wide_preview(single.as_ptr() as usize).is_none());
}
