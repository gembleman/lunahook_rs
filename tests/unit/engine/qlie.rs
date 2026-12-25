use super::*;
use crate::embed::HookFontType;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_gamedata_pack() {
    let input = DetectionEvidence::new(Architecture::X86, ["GameData/data01.pack"]);
    assert_eq!(QlieAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn filter_strips_ruby_and_control_tags() {
    let input_str =
        "[f,0][rf,0][s,36,36][c,$FFFFFFFF][rc,$FFFFFFFF]いわゆる『[rb,座業,すわりわざ]』で待機";
    let u16_units: Vec<u16> = input_str.encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&u16_units);
    let hp = crate::params::HookParam::default();

    qlie_filter(&mut buf, &hp);

    let decoded = buf.as_utf16();
    let result_str = String::from_utf16_lossy(&decoded);
    assert_eq!(result_str, "いわゆる『座業』で待機");
}

#[test]
fn discover_matches_qlie3_sig() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    let sig3 = [
        0x55, 0x8b, 0xec, 0x83, 0xc4, 0xe4, 0x53, 0x56, 0x57, 0x33, 0xd2, 0x89, 0x55, 0xfc,
    ];
    bytes[0x100..0x100 + sig3.len()].copy_from_slice(&sig3);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = QlieAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Esi.reg_offset());
    assert_eq!(hp.split, Register::Edi.reg_offset());
    assert_eq!(
        hp.flags,
        HookType::CODEC_UTF16 | HookType::DATA_INDIRECT | HookType::USING_SPLIT
    );
}

#[test]
fn type_argument_role_classifies_the_known_type_strings() {
    assert_eq!(
        type_argument_role(b"0_imo_message,0"),
        QlieTextRole::Scenario
    );
    assert_eq!(
        type_argument_role(b"0_messagetext,0"),
        QlieTextRole::Scenario
    );
    assert_eq!(type_argument_role(b"0_nametext,0"), QlieTextRole::Name);
    assert_eq!(
        type_argument_role(b"0_dialogmessage,0"),
        QlieTextRole::Other
    );

    assert_eq!(type_argument_role(b"0_message,0"), QlieTextRole::Other);
    assert_eq!(type_argument_role(b"0_statetext,1"), QlieTextRole::Other);

    assert_eq!(type_argument_role(b"button,0"), QlieTextRole::Unknown);

    assert_eq!(type_argument_role(b"file.png"), QlieTextRole::Other);
    assert_eq!(type_argument_role(b"[select]"), QlieTextRole::Other);
    assert_eq!(type_argument_role(b"plainstring"), QlieTextRole::Unknown);

    assert_eq!(type_argument_role(b""), QlieTextRole::Unknown);
}

#[test]
fn type_argument_role_lowers_before_comparison_like_stolower() {
    assert_eq!(
        type_argument_role(b"0_MessageText,0"),
        type_argument_role(b"0_messagetext,0")
    );
    assert_eq!(type_argument_role(b"0_NameText,0"), QlieTextRole::Name);
    assert_eq!(
        type_argument_role(b"0_DialogMessage,0"),
        QlieTextRole::Other
    );
}

#[test]
fn type_argument_role_rejects_non_ascii_and_oversize_tags() {
    assert_eq!(type_argument_role(&[0x20, b'a']), QlieTextRole::Other);
    assert_eq!(type_argument_role(&[0x82, 0x60]), QlieTextRole::Other);
    assert_eq!(type_argument_role(&[0xff]), QlieTextRole::Other);

    let long_tag = vec![b'a'; 0x42];
    assert_eq!(type_argument_role(&long_tag), QlieTextRole::Other);

    let ok_tag = vec![b'x'; 0x40];
    assert_eq!(type_argument_role(&ok_tag), QlieTextRole::Unknown);
}

fn context_with_edx(edx: usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.edx = edx;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdx = edx;
    }
    context
}

fn make_text_argument(text: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + text.len() + 1);
    buf.extend_from_slice(&(text.len() as u32).to_le_bytes());
    buf.extend_from_slice(text);
    buf.push(0);
    buf
}

fn reset_qlie_embed_state() {
    *QLIE_EMBED_STATE.lock().unwrap() = None;
}

#[test]
fn qlie_scenario_trim_returns_full_span_for_non_bracket_text() {
    let text = b"\x82\xa0\x82\xa2";
    assert_eq!(qlie_scenario_trim(text), Some((0, text.len())));
}

#[test]
fn qlie_scenario_trim_returns_none_for_ascii_only_bracket_text() {
    assert_eq!(qlie_scenario_trim(b"[n]"), None);
    assert_eq!(qlie_scenario_trim(b"[select]"), None);
}

#[test]
fn qlie_scenario_trim_skips_leading_ascii_tag_to_first_non_ascii_byte() {
    let mut text = b"[f,1]".to_vec();
    text.extend_from_slice(&[0x82, 0xa0]);
    assert_eq!(qlie_scenario_trim(&text), Some((5, 2)));
}

#[test]
fn qlie_embed_filter_replaces_ruby_markup_in_ansi_bytes() {
    let mut buffer =
        FilterBuffer::from_bytes(b"[rb,\x93\xfa\x96\x7b,\x82\xc9\x82\xf1]\x82\xc9\x82\xdb\x82\xf1");
    qlie_embed_filter(&mut buffer, &HookParam::default());
    let mut expected = b"\x93\xfa\x96\x7b".to_vec();
    expected.extend_from_slice(b"\x82\xc9\x82\xdb\x82\xf1");
    assert_eq!(buffer.as_bytes(), expected.as_slice());
}

#[test]
fn discover_finds_embed_qlie_via_call_site_signature() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0u8; 0x1000];

    bytes[0x1f0..0x1f4].copy_from_slice(&[0x55, 0x8b, 0xec, 0x6a]);
    bytes[0x300..0x308].copy_from_slice(&[0x3b, 0xd0, 0x7c, 0x02, 0x8b, 0xc2, 0x01, 0x05]);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let result = QlieAdapter.discover(&input);
    let candidates = result.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1f0);
    assert_eq!(candidates[0].config.name, "EmbedQLIE");
}

#[test]
fn discover_combines_embed_qlie_with_legacy_qlie3_hook() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0u8; 0x1000];

    bytes[0x1f0..0x1f4].copy_from_slice(&[0x55, 0x8b, 0xec, 0x6a]);
    bytes[0x300..0x308].copy_from_slice(&[0x3b, 0xd0, 0x7c, 0x02, 0x8b, 0xc2, 0x01, 0x05]);

    let sig3 = [
        0x55, 0x8b, 0xec, 0x83, 0xc4, 0xe4, 0x53, 0x56, 0x57, 0x33, 0xd2, 0x89, 0x55, 0xfc,
    ];
    bytes[0x500..0x500 + sig3.len()].copy_from_slice(&sig3);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let result = QlieAdapter.discover(&input);
    let candidates = result.candidates();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].config.name, "EmbedQLIE");
    assert_eq!(candidates[0].address, base + 0x1f0);
    assert_eq!(candidates[1].config.name, "QLIE3");
    assert_eq!(candidates[1].address, base + 0x500);
}

#[test]
fn discover_returns_no_match_when_neither_pattern_is_present() {
    let base = 0x0040_0000usize;
    let bytes = vec![0u8; 0x1000];
    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(QlieAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn embed_text_fun_extracts_plain_scenario_text_and_saves_state() {
    let _guard = QLIE_EMBED_STATE_TEST_LOCK.lock().unwrap();
    reset_qlie_embed_state();

    let text: &[u8] = &[0x82, 0xa0, 0x82, 0xa2, 0x82, 0xa4];
    let arg = make_text_argument(text);
    let edx = arg.as_ptr() as usize + 4;
    let context = context_with_edx(edx);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    qlie_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), text);
    assert_eq!(split, Some(QlieTextRole::Scenario as usize));

    reset_qlie_embed_state();
}

#[test]
fn embed_text_fun_skips_all_ascii_text() {
    let arg = make_text_argument(b"hello world");
    let edx = arg.as_ptr() as usize + 4;
    let context = context_with_edx(edx);
    let mut buffer = FilterBuffer::default();
    let mut split = None;
    qlie_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.as_bytes().is_empty());
    assert_eq!(split, None);
}

#[test]
fn embed_round_trip_reattaches_name_brackets_and_repeats_endtype_tag() {
    let _guard = QLIE_EMBED_STATE_TEST_LOCK.lock().unwrap();
    reset_qlie_embed_state();

    let mut original = vec![0x81, 0x79];
    original.extend_from_slice(&[0x82, 0xa0]);
    original.extend_from_slice(&[0x81, 0x7a]);
    original.extend_from_slice(b"[n]");

    let arg = make_text_argument(&original);
    let edx = arg.as_ptr() as usize + 4;
    let context = context_with_edx(edx);

    let mut buffer = FilterBuffer::default();
    let mut split = None;
    qlie_embed_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), &[0x82, 0xa0]);
    assert_eq!(split, Some(QlieTextRole::Name as usize));

    let write =
        qlie_embed_callback(&HookConfig::embed_qlie(), &context, b"NEW\0").expect("embed result");

    match write.ops.as_slice() {
        [
            EmbedOp::PointerToRegisterAt {
                register,
                buffer,
                offset,
            },
        ] => {
            assert_eq!(*register, Register::Edx);
            assert_eq!(*offset, 4);

            let len = u32::from_le_bytes(buffer[0..4].try_into().unwrap());

            let mut expected_body = vec![0x81, 0x79];
            expected_body.extend_from_slice(b"NEW");
            expected_body.extend_from_slice(&[0x81, 0x7a]);
            expected_body.extend_from_slice(b"[n]");
            expected_body.extend_from_slice(b"[n]");

            assert_eq!(len as usize, expected_body.len());
            assert_eq!(
                &buffer[4..4 + expected_body.len()],
                expected_body.as_slice()
            );
            assert_eq!(buffer[4 + expected_body.len()], 0);
            assert_eq!(buffer.len(), 4 + expected_body.len() + 1);
        }
        other => panic!("unexpected ops: {other:?}"),
    }

    reset_qlie_embed_state();
}

#[test]
fn embed_callback_returns_none_when_state_was_not_saved() {
    let _guard = QLIE_EMBED_STATE_TEST_LOCK.lock().unwrap();
    reset_qlie_embed_state();

    let arg = make_text_argument(b"plain ascii, no state saved");
    let edx = arg.as_ptr() as usize + 4;
    let context = context_with_edx(edx);
    assert!(qlie_embed_callback(&HookConfig::embed_qlie(), &context, b"x\0").is_none());

    reset_qlie_embed_state();
}

#[test]
fn embed_qlie_config_has_expected_font_hook_and_embed_fun() {
    let config = HookConfig::embed_qlie();
    assert!(config.hook_type.contains(HookType::EMBED_ABLE));
    assert!(config.embed_fun().is_some());
    assert_eq!(
        config.embed_hook_font(),
        HookFontType::F_EXTTEXTOUT_A | HookFontType::F_GET_TEXT_EXTENT_POINT32_A
    );
}

#[test]
fn qlie_scenario_trim_keeps_a_kana_that_ends_with_the_bracket_byte() {
    assert_eq!(qlie_scenario_trim(b"[f]\x83\x5d"), Some((3, 2)));
    assert_eq!(qlie_scenario_trim(b"[f]\x83\x5d[n]"), Some((3, 2)));
}
