use super::*;
use crate::context::HookContext;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::filters::FilterBuffer;
use crate::params::HookParam;

fn context_with_stack(slots: &mut [usize]) -> HookContext {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();
    context
}

fn retaddr_bytes(bytes: [u8; 4]) -> Vec<u8> {
    bytes.to_vec()
}

#[test]
fn detect_matches_malie_files() {
    let adapter = MalieAdapter;
    let input_ini = DetectionEvidence::new(Architecture::X86, vec!["Malie.ini"]);
    assert_eq!(adapter.detect(&input_ini), DetectionResult::Match);

    let input_exe = DetectionEvidence::new(Architecture::X86, vec!["Malie.exe"]);
    assert_eq!(adapter.detect(&input_exe), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["other.ini"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["Malie.ini"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_malie1_compound_signature() {
    let adapter = MalieAdapter;
    let mut code = vec![0x90; 0x10];

    let offset1 = code.len();
    code.extend_from_slice(&[0xc1, 0xe3, 0x05]);
    code.extend_from_slice(&[0x90; 0x10]);
    let offset2 = code.len() - (offset1 + 3);
    code.extend_from_slice(&[0x83, 0xc3]);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Malie");
    assert_eq!(candidates[0].address, 0x00400000 + offset1 + 3 + offset2);
}

#[test]
fn parse_text_size_stops_before_voice_marker() {
    let text = [0x3042u16, 0x7, 0x8, 0x76, 0x31, 0];
    assert_eq!(malie_parse_text_size(&text), 1);
}

#[test]
fn parse_text_size_includes_pause_marker() {
    let text = [0x3042u16, 0x7, 0x6];
    assert_eq!(malie_parse_text_size(&text), 3);
}

#[test]
fn parse_text_size_skips_embedded_null_inside_ruby() {
    let text = [
        0x7, 0x1, 0x9014, 0x7aef, 0xa, 0x3068, 0x305f, 0x3093, 0x0, 0x3001,
    ];
    assert_eq!(malie_parse_text_size(&text), text.len());
}

#[test]
fn parse_text_data_keeps_ruby_base_and_drops_reading() {
    let text = [
        0x7u16, 0x1, 0x9014, 0x7aef, 0xa, 0x3068, 0x305f, 0x3093, 0x0,
    ];
    assert_eq!(malie_parse_text_data(&text), vec![0x9014, 0x7aef]);
}

#[test]
fn parse_text_data_returns_empty_for_mismatched_ruby() {
    let text = [0x7u16, 0x1, 0x41, 0x42, 0];
    assert!(malie_parse_text_data(&text).is_empty());
}

#[test]
fn parse_text_data_fast_path_returns_whole_string_without_marker() {
    let text = [0x48u16, 0x69, 0];
    assert_eq!(malie_parse_text_data(&text), vec![0x48, 0x69]);
}

#[test]
fn parse_text_data_stops_at_voice_marker() {
    let text = [0x3042u16, 0x7, 0x8, 0x76, 0x31, 0];
    assert_eq!(malie_parse_text_data(&text), vec![0x3042]);
}

#[test]
fn parse_text_data_includes_pause_marker_itself() {
    let text = [0x3042u16, 0x7, 0x6];
    assert_eq!(malie_parse_text_data(&text), vec![0x3042, 0x7, 0x6]);
}

#[test]
fn filter_text_data_removes_short_pause_globally() {
    let mut data = vec![0x3042u16, 0x7, 0x4, 0x3044, 0x7, 0x4];
    malie_filter_text_data(&mut data);
    assert_eq!(data, vec![0x3042, 0x3044]);
}

#[test]
fn rtrim_strips_trailing_whitespace_and_pause_marker() {
    let text = [0x3042u16, 0x7, 0x6];
    assert_eq!(malie_rtrim(&text), 1);

    let text = [0x3042u16, 0x20, 0x3000];
    assert_eq!(malie_rtrim(&text), 1);

    let text = [0x3042u16];
    assert_eq!(malie_rtrim(&text), 1);
}

#[test]
fn replace_marker_with_zero_substitutes_malie_0() {
    let mut data = vec![0x41u16, 0x5b, 0x30, 0x5d, 0x42];
    malie_replace_marker_with_zero(&mut data);
    assert_eq!(data, vec![0x41, 0, 0x42]);
}

const SCENARIO_RETADDR_BYTES: [u8; 4] = [0x8b, 0x4e, 0x1c, 0x57];

#[test]
fn text_fun_collects_non_ascii_segments_and_sets_scenario_role() {
    let text: Vec<u16> = vec![0x7, 0x8, 0x76, 0x31, 0x0, 0x3042, 0x7, 0x6, 0x4f, 0x4b, 0x0];
    let retaddr = retaddr_bytes(SCENARIO_RETADDR_BYTES);
    let mut slots = [retaddr.as_ptr() as usize, text.as_ptr() as usize];
    let context = context_with_stack(&mut slots);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    malie_scenario_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_utf16().into_owned(), vec![0x3042]);
    assert_eq!(split, Some(MALIE_SCENARIO_ROLE));
}

#[test]
fn text_fun_returns_nothing_for_plain_ascii_text() {
    let text: Vec<u16> = "hello world\0".encode_utf16().collect();
    let retaddr = retaddr_bytes([0, 0, 0, 0]);
    let mut slots = [retaddr.as_ptr() as usize, text.as_ptr() as usize];
    let context = context_with_stack(&mut slots);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    malie_scenario_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert!(buffer.as_bytes().is_empty());
    assert_eq!(split, None);
}

#[test]
fn text_fun_returns_nothing_for_null_pointer() {
    let mut slots = [0usize, 0usize];
    let context = context_with_stack(&mut slots);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    malie_scenario_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.as_bytes().is_empty());
    assert_eq!(split, None);
}

#[test]
fn embed_callback_reassembles_segments_and_pads_five_zero_bytes() {
    let text: Vec<u16> = vec![0x7, 0x8, 0x76, 0x31, 0x0, 0x3042, 0x7, 0x6, 0x4f, 0x4b, 0x0];
    let retaddr = retaddr_bytes([0, 0, 0, 0]);
    let mut slots = [retaddr.as_ptr() as usize, text.as_ptr() as usize];
    let context = context_with_stack(&mut slots);

    let translated: Vec<u8> = [0x3044u16, 0]
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();

    let write = malie_scenario_embed_callback(&HookConfig::embed_malie(), &context, &translated)
        .expect("embed result");

    let expected_slot = context.stack_slot_address(1).unwrap();
    match write.ops.as_slice() {
        [
            EmbedOp::PointerToMemory {
                slot_address,
                buffer,
            },
        ] => {
            assert_eq!(*slot_address, expected_slot);

            let mut expected_units: Vec<u16> = vec![0x7, 0x8, 0x76, 0x31, 0x0];
            expected_units.push(0x3044);
            expected_units.extend_from_slice(&[0x7, 0x6]);
            expected_units.extend_from_slice(&[0x4f, 0x4b]);

            let mut expected_bytes: Vec<u8> = expected_units
                .iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            expected_bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0]);

            assert_eq!(buffer, &expected_bytes);
        }
        other => panic!("unexpected ops: {other:?}"),
    }
}

#[test]
fn embed_callback_returns_none_when_translation_matches_original() {
    let text: Vec<u16> = vec![0x3042, 0];
    let retaddr = retaddr_bytes([0, 0, 0, 0]);
    let mut slots = [retaddr.as_ptr() as usize, text.as_ptr() as usize];
    let context = context_with_stack(&mut slots);

    let translated: Vec<u8> = [0x3042u16, 0]
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();

    assert!(
        malie_scenario_embed_callback(&HookConfig::embed_malie(), &context, &translated).is_none()
    );
}

#[test]
fn embed_callback_returns_none_for_plain_ascii_text() {
    let text: Vec<u16> = "hello\0".encode_utf16().collect();
    let retaddr = retaddr_bytes([0, 0, 0, 0]);
    let mut slots = [retaddr.as_ptr() as usize, text.as_ptr() as usize];
    let context = context_with_stack(&mut slots);

    assert!(malie_scenario_embed_callback(&HookConfig::embed_malie(), &context, b"x\0").is_none());
}

#[test]
fn embed_malie_config_has_embed_fun_and_expected_flags() {
    let config = HookConfig::embed_malie();
    assert!(config.hook_type.contains(HookType::EMBED_ABLE));
    assert!(config.hook_type.contains(HookType::CODEC_UTF16));
    assert!(config.hook_type.contains(HookType::USING_STRING));
    assert!(config.embed_fun().is_some());
    assert_eq!(
        config.embed_hook_font(),
        crate::embed::HookFontType::empty()
    );
}

#[test]
fn discover_finds_embed_malie_via_byte_signature() {
    let adapter = MalieAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90u8; 0x800];

    code[0x2f8..0x300].copy_from_slice(&[0xcc; 8]);

    let sig: Vec<u8> = vec![
        0x83, 0xc4, 0x08, 0x85, 0xdb, 0x74, 0x12, 0x8b, 0xcf, 0x8b, 0xfb, 0x8b, 0xc1, 0xc1, 0xe9,
        0x02, 0xf3, 0xa5, 0x8b, 0xc8, 0x83, 0xe1, 0x03, 0xf3, 0xa4,
    ];
    let sig_addr = 0x305;
    code[sig_addr..sig_addr + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    let embed: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "EmbedMalie")
        .collect();
    assert_eq!(embed.len(), 1);
    assert_eq!(embed[0].address, base + 0x300);
}
