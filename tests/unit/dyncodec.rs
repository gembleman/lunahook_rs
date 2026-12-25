use super::*;

struct FakeCp932;

impl CodepageConverter for FakeCp932 {
    fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
        match codepage {
            932 => match bytes {
                [0x82, 0xa0] => Some(vec![0x3042]),
                [0x82, 0xa2] => Some(vec![0x3044]),
                [b] => Some(vec![*b as u16]),
                _ => None,
            },
            _ => Some(bytes.iter().map(|&b| b as u16).collect()),
        }
    }
    fn from_wide(&self, codepage: u32, text: &[u16]) -> Vec<u8> {
        match codepage {
            932 => match text {
                [0x3042] => vec![0x82, 0xa0],
                [0x3044] => vec![0x82, 0xa2],
                [c] if *c <= 127 => vec![*c as u8],
                _ => vec![],
            },
            _ => text.iter().map(|&c| c as u8).collect(),
        }
    }
    fn get_acp(&self) -> u32 {
        936
    }
}

#[test]
fn dynsjis_classifies_shift_jis_lead_bytes() {
    assert!(is_lead_byte(0x81));
    assert!(is_lead_byte(0x9f));
    assert!(!is_lead_byte(0xa0 + 1));
    assert!(!is_lead_byte(0xdf));
    assert!(is_lead_byte(0xe0));
    assert!(is_lead_byte(0xff));
    assert!(!is_lead_byte(0x7f));
    assert!(is_lead_byte(0x80));
}

#[test]
fn dynsjis_steps_forward_and_backward() {
    let bytes = [0x82, 0xa0, 0x41, 0x82, 0xa2];
    assert_eq!(next_char(&bytes, 0), 2);
    assert_eq!(next_char(&bytes, 2), 3);
    assert_eq!(next_char(&bytes, 3), 5);
    assert_eq!(next_char(&bytes, 5), 5);
    assert_eq!(next_char(&bytes, 4), 5);

    assert_eq!(prev_char(&bytes, 5, 0), 4);
    assert_eq!(prev_char(&bytes, 4, 0), 3);
    assert_eq!(prev_char(&bytes, 3, 0), 1);
    assert_eq!(prev_char(&bytes, 2, 0), 0);
    assert_eq!(prev_char(&bytes, 1, 0), 0);
    assert_eq!(prev_char(&bytes, 0, 0), 0);

    let leads = [0x82, 0xa0, 0x82, 0xa0, 0x41];
    assert_eq!(prev_char(&leads, 4, 0), 2);
    assert_eq!(prev_char(&leads, 2, 0), 0);

    assert_eq!(prev_char(&bytes, 5, 4), 4);
}

#[test]
fn codec_capacity_matches_the_region_arithmetic() {
    let codec = DynamicShiftJisCodec::new(932);
    assert_eq!(codec.capacity(), 47 * 67 + 18 * 255);
    assert_eq!(codec.capacity(), codec.capacity());
    let mut codec = DynamicShiftJisCodec::new(932);
    codec.set_minimum_second_byte(0x40);

    assert_eq!(codec.capacity(), 47 * 3 + 18 * 191);
    assert_eq!(codec.minimum_second_byte(), 0x40);
}

#[test]
fn minimum_second_byte_rejects_values_that_empty_the_row() {
    let mut codec = DynamicShiftJisCodec::new(932);
    assert!(!codec.set_minimum_second_byte(0x43));
    assert_eq!(codec.minimum_second_byte(), 0);
    assert!(codec.capacity() > 0);
}

#[test]
fn encode_char_std_round_trips_through_decode_char() {
    let mut codec = DynamicShiftJisCodec::new(932);

    let pair = codec.encode_char_std(0x2603);
    assert_eq!(pair, vec![0x81, 0x01]);
    assert_eq!(codec.decode_char(0x81, 0x01), Some(0x2603));
    assert_eq!(codec.size(), 1);

    assert_eq!(codec.encode_char_std(0x2603), vec![0x81, 0x01]);
    assert_eq!(codec.size(), 1);
}

#[test]
fn encode_char_std_spans_the_region_boundaries() {
    let mut codec = DynamicShiftJisCodec::new(932);
    assert_eq!(codec.capacity(), 7739);

    let mut last_81 = None;
    let mut first_e0 = None;
    let mut last_f0 = None;
    for i in 0..7739u32 {
        let pair = codec.encode_char_std((0x1000 + i) as u16);
        match i {
            2076 => last_81 = Some(pair),
            2077 => first_e0 = Some(pair),
            7738 => last_f0 = Some(pair),
            _ => {}
        }
    }
    assert_eq!(codec.size(), 7739);
    assert!(codec.is_full());
    assert_eq!(last_81, Some(vec![0x9f, 0xff]));
    assert_eq!(first_e0, Some(vec![0xe0, 0x01]));
    assert_eq!(last_f0, Some(vec![0xff, 0xff]));

    assert_eq!(codec.decode_char(0x9f, 0xff), Some(0x1000 + 2076));
    assert_eq!(codec.decode_char(0xe0, 0x01), Some(0x1000 + 2077));
    assert_eq!(codec.decode_char(0xff, 0xff), Some(0x1000 + 7738));

    let full = codec.encode_char_std(0x9999);
    assert!(full.is_empty());
}

#[test]
fn decode_char_negative_index_terms_miss_instead_of_underflowing() {
    let mut codec = DynamicShiftJisCodec::new(932);
    codec.encode_char_std(0x2603);

    assert_eq!(codec.decode_char(0x81, 0x00), None);
    assert_eq!(codec.decode_char(0xe0, 0x00), None);
    assert_eq!(codec.decode_char(0x80, 0x00), None);
    assert_eq!(codec.decode_char(0xa0, 0x00), None);
    assert_eq!(codec.decode_char(0xf0, 0x00), None);

    assert_eq!(codec.decode_char(0x82, 0x01), None);

    codec.set_minimum_second_byte(0x40);
    assert_eq!(codec.decode_char(0x81, 0x40), None);
    assert_eq!(codec.decode_char(0x80, 0x40), None);

    assert_eq!(codec.encode_char_std(0x2603), vec![0x81, 0xfd]);
    assert_eq!(codec.decode_char(0x81, 0xfd), Some(0x2603));
}

#[test]
fn encode_std_keeps_encodable_chars_standard_and_dynamically_assigns_the_rest() {
    let convert = FakeCp932;
    let mut codec = DynamicShiftJisCodec::new(932);

    let (bytes, dynamic) = codec.encode_std(&[0x41, 0x3042, 0x42], &convert);
    assert!(!dynamic);
    assert_eq!(bytes, vec![0x41, 0x82, 0xa0, 0x42]);
    assert!(codec.is_empty());

    let (bytes, dynamic) = codec.encode_std(&[0x2603], &convert);
    assert!(dynamic);
    assert_eq!(bytes, vec![0x81, 0x01]);
    assert_eq!(codec.size(), 1);
}

#[test]
fn encode_std_unencodable_round_trip_failure_takes_the_dynamic_row() {
    let convert = FakeCp932;
    let mut codec = DynamicShiftJisCodec::new(932);

    let (bytes, dynamic) = codec.encode_std(&[0x3044], &convert);
    assert!(!dynamic);
    assert_eq!(bytes, vec![0x82, 0xa2]);

    let (bytes, dynamic) = codec.encode_std(&[0x2603], &convert);
    assert!(dynamic);
    assert_eq!(bytes, vec![0x81, 0x01]);
    assert_eq!(codec.decode_char(0x81, 0x01), Some(0x2603));
}

#[test]
fn decode_maps_standard_and_dynamic_bytes_back() {
    let convert = FakeCp932;
    let mut codec = DynamicShiftJisCodec::new(932);

    codec.encode_char_std(0x2603);
    assert_eq!(codec.size(), 1);

    let (text, dynamic) = codec.decode(&[0x82, 0xa0], &convert);
    assert!(!dynamic);
    assert_eq!(text, vec![0x3042]);

    let (text, dynamic) = codec.decode(&[0x81, 0x01], &convert);
    assert!(dynamic);
    assert_eq!(text, vec![0x2603]);

    let (text, dynamic) = codec.decode(&[0xb1], &convert);
    assert!(!dynamic);
    assert_eq!(text, vec![0xb1]);

    let (text, dynamic) = codec.decode(&[0x81, 0x7f], &convert);
    assert!(!dynamic);
    assert_eq!(text, vec![0x81u16 | ((0x7fu16) << 8)]);
}

#[test]
fn decode_truncated_tail_matches_the_original_return() {
    let convert = FakeCp932;
    let mut codec = DynamicShiftJisCodec::new(932);
    codec.encode_char_std(0x2603);
    let (text, dynamic) = codec.decode(&[0x82, 0xa0, 0x81], &convert);
    assert!(!dynamic);
    assert_eq!(text, vec![0x3042]);
}

#[test]
fn empty_table_decode_is_plain_codepage_conversion() {
    let convert = FakeCp932;
    let codec = DynamicShiftJisCodec::new(932);
    let (text, dynamic) = codec.decode(&[0x82, 0xa0], &convert);
    assert!(!dynamic);
    assert_eq!(text, vec![0x3042]);

    let (text, dynamic) = codec.decode(&[0x81, 0x01], &convert);
    assert!(!dynamic);
    assert!(text.is_empty());
}

#[test]
fn codepage_zero_is_a_passthrough_boundary() {
    let convert = FakeCp932;
    let mut codec = DynamicShiftJisCodec::new(0);

    let (bytes, dynamic) = codec.encode_std(&[0x3042, 0x41], &convert);
    assert!(!dynamic);

    assert_eq!(bytes, vec![0x42, 0x41]);
    let (text, dynamic) = codec.decode(&[0x82, 0xa0], &convert);
    assert!(!dynamic);
    assert_eq!(text, vec![0x82, 0xa0]);
}

struct BatchCp932;

impl CodepageConverter for BatchCp932 {
    fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
        if codepage != 932 {
            return Some(bytes.iter().map(|&byte| byte as u16).collect());
        }
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                byte if byte <= 127 => {
                    out.push(byte as u16);
                    i += 1;
                }
                0xa1..=0xdf => {
                    out.push(bytes[i] as u16);
                    i += 1;
                }
                lead @ (0x81..=0x9f | 0xe0..=0xef) => {
                    let trail = *bytes.get(i + 1)?;
                    match (lead, trail) {
                        (0x82, 0xa0) => out.push(0x3042),
                        (0x82, 0xa2) => out.push(0x3044),
                        _ => return None,
                    }
                    i += 2;
                }
                _ => return None,
            }
        }
        Some(out)
    }

    fn from_wide(&self, codepage: u32, text: &[u16]) -> Vec<u8> {
        match codepage {
            932 => text
                .iter()
                .flat_map(|&c| match c {
                    0x3042 => vec![0x82, 0xa0],
                    0x3044 => vec![0x82, 0xa2],
                    c if c <= 127 || (0xa1..=0xdf).contains(&c) => vec![c as u8],
                    _ => vec![],
                })
                .collect(),
            _ => text.iter().map(|&c| c as u8).collect(),
        }
    }

    fn get_acp(&self) -> u32 {
        936
    }
}

#[test]
fn decode_batches_ascii_and_pair_runs() {
    let convert = BatchCp932;
    let mut codec = DynamicShiftJisCodec::new(932);
    codec.encode_char_std(0x2603);

    let data = [b'A', b'b', 0xb1, 0xb2, 0x82, 0xa0, 0x82, 0xa2, 0x81, 0x01];
    let (text, dynamic) = codec.decode(&data, &convert);
    assert!(dynamic);
    assert_eq!(
        text,
        vec![b'A' as u16, b'b' as u16, 0xb1, 0xb2, 0x3042, 0x3044, 0x2603,]
    );
}

#[test]
fn decode_batch_and_per_unit_paths_agree() {
    let mut codec = DynamicShiftJisCodec::new(932);
    codec.encode_char_std(0x2603);
    let data = [b'x', 0xb1, 0xb3, 0x82, 0xa0, 0x82, 0xa2, 0x81, 0x01];
    let (batched, batched_dynamic) = codec.decode(&data, &BatchCp932);
    let (per_unit, per_unit_dynamic) = codec.decode(&data, &FakeCp932);
    assert_eq!(batched, per_unit);
    assert_eq!(batched_dynamic, per_unit_dynamic);
}

struct FakeCp936;

impl CodepageConverter for FakeCp936 {
    fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
        match codepage {
            936 => match bytes {
                [0xa1, 0xa1] => Some(vec![0x3000]),
                _ => None,
            },
            _ => Some(bytes.iter().map(|&b| b as u16).collect()),
        }
    }
    fn from_wide(&self, codepage: u32, text: &[u16]) -> Vec<u8> {
        match codepage {
            936 => match text {
                [0x3000] => vec![0xa1, 0xa1],
                _ => vec![],
            },
            _ => text.iter().map(|&c| c as u8).collect(),
        }
    }
    fn get_acp(&self) -> u32 {
        936
    }
}

#[test]
fn decode_converts_halfwidth_kana_one_byte_at_a_time_on_dbcs_pages() {
    let convert = FakeCp936;

    let mut codec = DynamicShiftJisCodec::new(936);
    codec.encode_char_std(0x2603);
    let (text, dynamic) = codec.decode(&[0xa1, 0xa1], &convert);
    assert!(!dynamic);
    assert!(text.is_empty());
}

#[test]
fn decode_unmappable_pair_inside_a_standard_run_is_dropped() {
    let convert = BatchCp932;

    let mut codec = DynamicShiftJisCodec::new(932);
    codec.encode_char_std(0x2603);

    let data = [0x82, 0xa0, 0x83, 0x40, 0x82, 0xa2];
    let (text, dynamic) = codec.decode(&data, &convert);
    assert!(!dynamic);
    assert_eq!(text, vec![0x3042, 0x3044]);
}

#[test]
fn decode_truncated_tail_stops_through_the_batch_path() {
    let convert = BatchCp932;
    let mut codec = DynamicShiftJisCodec::new(932);
    codec.encode_char_std(0x2603);

    let (text, dynamic) = codec.decode(&[0x82, 0xa0, 0x81], &convert);
    assert!(!dynamic);
    assert_eq!(text, vec![0x3042]);
}

#[test]
fn normalize_codepage_maps_thread_and_oem_to_acp() {
    assert_eq!(normalize_codepage(0), 0);
    assert_eq!(normalize_codepage(1), 0);
    assert_eq!(normalize_codepage(3), 0);
    assert_eq!(normalize_codepage(2), 2);
    assert_eq!(normalize_codepage(932), 932);
}
