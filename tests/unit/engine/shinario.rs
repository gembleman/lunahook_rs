use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_rio_ini_or_war_files() {
    let adapter = ShinarioAdapter;
    let ini = DetectionEvidence::new(Architecture::X86, ["RIO.INI"]);
    assert_eq!(adapter.detect(&ini), DetectionResult::Match);
    let war = DetectionEvidence::new(Architecture::X86, ["scene.war"]);
    assert_eq!(adapter.detect(&war), DetectionResult::Match);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn parse_version_reads_the_ini_marker() {
    assert_eq!(parse_version("[椎名里緒 v2.50]\r\n".as_bytes()), Some(50));
    assert_eq!(parse_version("[椎名里緒 v2.47]".as_bytes()), Some(47));
    assert_eq!(parse_version("[椎名里緒]".as_bytes()), None);
}

#[test]
fn ini_version_read_is_bounded_and_stops_at_nul() {
    let mut after_nul = b"[ShinaRio v2.20]\0[ShinaRio v2.50]".to_vec();
    assert_eq!(parse_ini_version(&after_nul), Some(20));

    after_nul.clear();
    after_nul.resize(0x40, b' ');
    after_nul.extend_from_slice(b"[ShinaRio v2.50]");
    assert_eq!(parse_ini_version(&after_nul), None);
}

#[test]
fn runtime_version_prefers_rio_then_process_basename_and_unknown_is_zero() {
    let unique = format!(
        "lunahook-shinario-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let directory = std::env::temp_dir().join(unique);
    std::fs::create_dir(&directory).unwrap();
    {
        std::fs::write(directory.join("SAMPLE_GAME.ini"), b"[ShinaRio v2.50]\r\n").unwrap();
        assert_eq!(
            runtime_version_in(&directory, Some(r"C:\sample\SAMPLE_GAME.EXE")),
            50
        );

        std::fs::write(
            directory.join("RIO.INI"),
            b"[ShinaRio v2.47]\0[ShinaRio v2.50]",
        )
        .unwrap();
        assert_eq!(
            runtime_version_in(&directory, Some(r"C:\sample\SAMPLE_GAME.EXE")),
            47
        );

        std::fs::write(directory.join("RIO.INI"), b"[not a ShinaRio version]").unwrap();
        assert_eq!(runtime_version_in(&directory, Some("SAMPLE_GAME.EXE")), 0);

        std::fs::remove_file(directory.join("RIO.INI")).unwrap();
        let mut overlong = vec![b' '; 0x40];
        overlong.extend_from_slice(b"[ShinaRio v2.50]");
        std::fs::write(directory.join("SAMPLE_GAME.ini"), overlong).unwrap();
        assert_eq!(runtime_version_in(&directory, Some("SAMPLE_GAME.EXE")), 0);
        assert_eq!(runtime_version_in(&directory, None), 0);
    }
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn modern_discovery_installs_embed_and_trigger_candidates() {
    let input = ScanEvidence::new(Architecture::X86, [] as [crate::engine::ScanRange; 0]);
    let result =
        ShinarioAdapter.discover_with_exports_and_version(&input, Some(0x1000), Some(0x2000), 50);
    let candidates = result.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, 0x1000);
    assert_eq!(candidates[0].config.name, "EmbedShinario");
    assert_eq!(candidates[1].address, 0x2000);
    assert_eq!(candidates[1].config.name, "ShinaRio trigger");

    let extraction = candidates[0].config.extraction;
    assert_eq!(extraction.source, ExtractionSource::Register(Register::Esi));
    assert_eq!(extraction.indirect, Indirection::Indirect { index: 0x160 });
    assert_eq!(extraction.encoding, SourceEncoding::Ansi { codepage: 932 });
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::NO_CONTEXT)
    );
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::EMBED_ABLE | HookType::EMBED_DYNA_SJIS)
    );
    assert!(
        !candidates[0]
            .config
            .hook_type
            .contains(HookType::FULL_STRING)
    );
    assert!(candidates[0].config.text_fun.is_some());
}

#[test]
fn version_matrix_keeps_the_original_layout_branches() {
    let input = ScanEvidence::new(Architecture::X86, [] as [crate::engine::ScanRange; 0]);
    for version in [0, 20, 21, 39, 40, 47, 48, 49, 50] {
        let result = ShinarioAdapter.discover_with_exports_and_version(
            &input,
            Some(0x1000),
            Some(0x2000),
            version,
        );
        let candidates = result.candidates();
        let expected_count = usize::from(version >= 50) + 1;
        assert_eq!(candidates.len(), expected_count, "version {version}");

        if version <= 20 {
            let config = &candidates[0].config;
            assert_eq!(config.name, EXTTEXT_SYMBOL, "version {version}");
            assert_eq!(
                config.extraction.source,
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
            );
            assert_eq!(
                config.extraction.length_offset.map(|offset| offset.get()),
                Some(3)
            );
            assert_eq!(
                config.split,
                Some(SplitSpec {
                    source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                    indirect: None,
                })
            );
            continue;
        }

        let config = &candidates[0].config;
        let expected_source = if version >= 48 {
            Register::Esi
        } else {
            Register::Ebp
        };
        let expected_offset = if version >= 40 { 0x160 } else { 0x54 };
        assert_eq!(config.name, "EmbedShinario", "version {version}");
        assert_eq!(
            config.extraction.source,
            ExtractionSource::Register(expected_source)
        );
        assert_eq!(
            config.extraction.indirect,
            Indirection::Indirect {
                index: expected_offset
            },
            "version {version}"
        );
        assert_eq!(candidates[0].address, 0x1000);
        if version >= 50 {
            assert_eq!(candidates[1].address, 0x2000);
            assert_eq!(candidates[1].config.name, "ShinaRio trigger");
        }
    }
}

#[test]
fn pc_hook_predicates_match_the_original_version_thresholds() {
    assert!(wants_legacy_gdi_pc_hook(0));
    assert!(wants_legacy_gdi_pc_hook(20));
    assert!(!wants_legacy_gdi_pc_hook(21));
    assert!(!wants_legacy_gdi_pc_hook(49));
    assert!(!wants_legacy_gdi_pc_hook(50));

    assert!(!wants_trigger_pc_hooks(21));
    assert!(!wants_trigger_pc_hooks(49));
    assert!(wants_trigger_pc_hooks(50));
    assert!(wants_trigger_pc_hooks(248));
}

#[test]
fn shinario_filters_match_the_runtime_suffix_rules() {
    let mut scenario = crate::filters::FilterBuffer::from_bytes(b"abc\n_t!tag/>def");
    shinario_filter(&mut scenario, &crate::params::HookParam::default());
    assert_eq!(scenario.as_bytes(), b"abc>def");

    let mut read = crate::filters::FilterBuffer::from_bytes(b"abc_rdef_t!tag>ghi");
    shinario_read_filter(&mut read, &crate::params::HookParam::default());
    assert_eq!(read.as_bytes(), b"abcdefghi");
}

#[test]
fn modern_scenario_reads_the_gdi_pointer_and_length() {
    let mut storage = b"full scenario text and ignored suffix".to_vec();
    let current = storage.as_mut_ptr() as usize;
    let mut stack = [0usize; 4];
    stack[2] = current;
    stack[3] = b"full scenario text".len();

    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let hp = HookConfig::shinario_scenario(50)
        .hook_param(0x7584_5230)
        .unwrap();
    let mut buffer = crate::filters::FilterBuffer::new();
    let mut split = None;
    shinario_scenario_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"full scenario text");
}

#[cfg(target_arch = "x86")]
#[test]
fn modern_scenario_ignores_the_changing_engine_buffer() {
    reset_shinario_filter_state();
    let mut cumulative = b"changing cumulative buffer\0".to_vec();
    let cumulative_pointer = cumulative.as_mut_ptr() as usize;
    let mut glyph = [0x82, 0xa0, b'X', 0];
    let current = glyph.as_mut_ptr() as usize;
    let mut argument = vec![0u8; 0x16c];
    argument[0x160..0x164].copy_from_slice(&(cumulative_pointer as u32).to_le_bytes());
    argument[MODERN_SCRIPT_CURSOR..MODERN_LINE_ORIGIN].copy_from_slice(&0u32.to_le_bytes());
    let mut stack = [0usize; 4];
    stack[2] = current;
    stack[3] = 2;

    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.esi = argument.as_mut_ptr() as usize;
    context.stack = stack.as_mut_ptr();
    let hp = HookConfig::shinario_scenario(50)
        .hook_param(0x7584_5230)
        .unwrap();
    let mut buffer = crate::filters::FilterBuffer::new();
    let mut split = None;
    shinario_scenario_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), &[0x82, 0xa0]);
}

#[cfg(target_arch = "x86")]
fn measure_glyph(engine: &mut [u8], script: usize, offset: usize, len: usize) -> Vec<u8> {
    engine[0x168..0x16c].copy_from_slice(&((script + offset + len) as u32).to_le_bytes());
    let mut stack = [0usize; 4];
    stack[2] = script + offset;
    stack[3] = len;

    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.esi = engine.as_mut_ptr() as usize;
    context.stack = stack.as_mut_ptr();
    let hp = HookConfig::shinario_scenario(50)
        .hook_param(0x7584_5230)
        .unwrap();
    let mut buffer = crate::filters::FilterBuffer::new();
    let mut split = None;
    shinario_scenario_text_fun(&context, &hp, &mut buffer, &mut split);
    buffer.into_bytes()
}

#[cfg(target_arch = "x86")]
#[test]
fn modern_scenario_reads_the_whole_message_from_the_script_cursor() {
    reset_shinario_filter_state();
    let mut script =
        b"\x81\x75\x82\xb1\x82\xf1\x82\xc9\x82\xbf\x82\xcd\x81\x76\0\x82\xb1\x82\xf1\x82\xce\x82\xf1\x82\xcd\0"
            .to_vec();
    let base = script.as_mut_ptr() as usize;
    let first = script[..14].to_vec();
    let second = script[15..25].to_vec();
    let mut engine = vec![0u8; 0x16c];

    assert_eq!(measure_glyph(&mut engine, base, 0, 2), first);
    assert_eq!(measure_glyph(&mut engine, base, 6, 2), first);
    assert_eq!(measure_glyph(&mut engine, base, 12, 2), first);

    assert_eq!(measure_glyph(&mut engine, base, 15, 2), second);
    assert_eq!(measure_glyph(&mut engine, base, 19, 2), second);

    assert_eq!(measure_glyph(&mut engine, base, 0, 2), first);
    assert_eq!(measure_glyph(&mut engine, base, 8, 2), first);
}

#[test]
fn duplicate_suppression_is_scoped_to_the_hook_and_session() {
    reset_shinario_filter_state();
    let first_hook = crate::params::HookParam::new(0x1000);
    let second_hook = crate::params::HookParam::new(0x2000);

    let mut first = crate::filters::FilterBuffer::from_bytes(b"same line");
    shinario_filter(&mut first, &first_hook);
    assert_eq!(first.as_bytes(), b"same line");

    let mut other_hook = crate::filters::FilterBuffer::from_bytes(b"same line");
    shinario_filter(&mut other_hook, &second_hook);
    assert_eq!(other_hook.as_bytes(), b"same line");

    let mut duplicate = crate::filters::FilterBuffer::from_bytes(b"same line");
    shinario_filter(&mut duplicate, &first_hook);
    assert!(duplicate.is_empty());

    reset_shinario_filter_state();
    let mut new_session = crate::filters::FilterBuffer::from_bytes(b"same line");
    shinario_filter(&mut new_session, &first_hook);
    assert_eq!(new_session.as_bytes(), b"same line");
}

#[test]
fn duplicate_suppression_does_not_cross_callback_threads() {
    let hook = crate::params::HookParam::new(0x3000);
    let mut current = crate::filters::FilterBuffer::from_bytes(b"thread line");
    shinario_filter(&mut current, &hook);
    assert_eq!(current.as_bytes(), b"thread line");

    let joined = std::thread::spawn(move || {
        let mut other = crate::filters::FilterBuffer::from_bytes(b"thread line");
        shinario_filter(&mut other, &hook);
        other.into_bytes()
    })
    .join()
    .unwrap();
    assert_eq!(joined, b"thread line");
}

fn render_in(engine: usize, script: u32, y: u32, glyph: &[u8]) -> ShinarioRender {
    assert!(!glyph.is_empty() && glyph.len() <= 2);
    ShinarioRender {
        engine,
        key: ShinarioRenderKey {
            script,
            x: 0x224,
            y,
            glyph: u16::from(glyph[0]) | (u16::from(*glyph.get(1).unwrap_or(&0)) << 8),
            glyph_len: glyph.len() as u8,
        },
    }
}

fn render(script: u32, y: u32, glyph: &[u8]) -> ShinarioRender {
    render_in(0x505e84, script, y, glyph)
}

#[test]
fn render_keys_drop_only_repeats_inside_one_engine_object() {
    let mut keys = ShinarioRenderKeys::default();
    assert!(keys.accept(render(0x1000, 0x224, &[0x82, 0xa0])));
    assert!(!keys.accept(render(0x1000, 0x224, &[0x82, 0xa0])));

    assert!(keys.accept(render(0x1002, 0x243, &[0x82, 0xa0])));
    assert!(keys.accept(render(0x1004, 0x224, &[0x82, 0xa0])));

    assert!(keys.accept(render_in(0x5074f8, 0x2000, 0xaf, &[0x81, 0x79])));
    assert!(!keys.accept(render_in(0x5074f8, 0x2000, 0xaf, &[0x81, 0x79])));
    assert!(keys.accept(render(0x1000, 0x224, &[0x82, 0xa0])));
}

#[test]
fn the_second_pass_is_dropped_and_the_name_box_is_not() {
    const NAME_BOX: usize = 0x5074f8;
    const MESSAGE_BOX: usize = 0x505e84;
    let mut keys = ShinarioRenderKeys::default();

    let name = [
        render_in(NAME_BOX, 0x4d39b9b, 0xbc, &[0x81, 0x79]),
        render_in(NAME_BOX, 0x4d39b9d, 0xd6, &[0x83, 0x8c]),
        render_in(NAME_BOX, 0x4d39b9f, 0xf0, &[0x83, 0x6d]),
        render_in(NAME_BOX, 0x4d39ba1, 0x10a, &[0x81, 0x7a]),
    ];
    let line: Vec<_> = [
        (0x4d3529e, 0x319, [0x81, 0x75]),
        (0x4d352a0, 0x338, [0x82, 0xb1]),
        (0x4d352a2, 0x357, [0x82, 0xb1]),
        (0x4d352a4, 0x376, [0x81, 0x76]),
    ]
    .into_iter()
    .map(|(script, y, glyph)| render_in(MESSAGE_BOX, script, y, &glyph))
    .collect();

    for _ in 0..3 {
        assert!(name.iter().copied().all(|render| keys.accept(render)));
        assert!(line.iter().copied().all(|render| keys.accept(render)));
        assert!(line.iter().copied().all(|render| !keys.accept(render)));
    }
}

#[test]
fn render_key_storage_is_bounded() {
    let mut keys = ShinarioRenderKeys::default();
    for index in 0..SHINARIO_RENDER_KEY_LIMIT {
        assert!(keys.accept(render(index as u32, index as u32, b"A")));
    }
    assert_eq!(keys.seen.len(), SHINARIO_RENDER_KEY_LIMIT);

    assert!(keys.accept(render(0, 0, b"A")));
    assert_eq!(keys.seen.len(), 1);
}

fn ruby_line() -> Vec<u8> {
    let mut line = b"\x81\x75".to_vec();
    line.extend_from_slice(b"_t!250,04,01,");
    line.extend_from_slice(b"\x82\xb1\x82\xc6\x82\xb2\x82\xc6");
    line.extend_from_slice(b"/\x82\xa0\x81\x76");
    line
}

#[test]
fn ruby_is_kept_next_to_the_text_it_belongs_to() {
    let mut expected = b"\x81\x75\x82\xa0(".to_vec();
    expected.extend_from_slice(b"\x82\xb1\x82\xc6\x82\xb2\x82\xc6");
    expected.extend_from_slice(b")\x81\x76");
    assert_eq!(shinario_expand_ruby(&ruby_line()), expected);

    let mut two = b"_t!250,02,02,\x82\xb5\x82\xdc/".to_vec();
    two.extend_from_slice(b"\x82\xa0\x82\xa2\x82\xa4");
    assert_eq!(
        shinario_expand_ruby(&two),
        b"\x82\xa0\x82\xa2(\x82\xb5\x82\xdc)\x82\xa4".to_vec()
    );

    let mut split = b"_t!250,01,02,\x83\x4a/\x82\xa0\x82\xa2".to_vec();
    split.extend_from_slice(b"_t!250,02,02,\x83\x57\x83\x6d/\x82\xa4\x82\xa6");
    assert_eq!(
        shinario_expand_ruby(&split),
        b"\x82\xa0\x82\xa2\x82\xa4\x82\xa6(\x83\x4a\x83\x57\x83\x6d)".to_vec()
    );
    assert_eq!(
        shinario_ruby_texts(&split),
        vec![b"\x83\x4a\x83\x57\x83\x6d".to_vec()]
    );

    assert_eq!(
        shinario_expand_ruby(b"\x81\x75\x82\xa0\x81\x76"),
        b"\x81\x75\x82\xa0\x81\x76".to_vec()
    );
    assert_eq!(shinario_expand_ruby(b"abc_t!tag>def"), b"abcdef".to_vec());
    assert_eq!(shinario_expand_ruby(b"abc_t!tag/def"), b"abcdef".to_vec());
    assert_eq!(
        shinario_expand_ruby(b"abc_t!250,02"),
        b"abc_t!250,02".to_vec()
    );
}

#[test]
fn a_bouten_ruby_leaves_only_the_text() {
    let mut bouten = b"_t!250,02,02,\x81\x45\x81\x45/".to_vec();
    bouten.extend_from_slice(b"\x82\xa0\x82\xa2");
    assert_eq!(shinario_expand_ruby(&bouten), b"\x82\xa0\x82\xa2".to_vec());

    assert_eq!(
        shinario_ruby_texts(&bouten),
        vec![b"\x81\x45\x81\x45".to_vec()]
    );

    let mixed = b"_t!250,02,01,\x81\x45\x82\xa0/\x82\xa2".to_vec();
    assert_eq!(
        shinario_expand_ruby(&mixed),
        b"\x82\xa2(\x81\x45\x82\xa0)".to_vec()
    );
}

#[test]
fn ruby_text_is_taken_from_the_markup() {
    assert_eq!(
        shinario_ruby_texts(&ruby_line()),
        vec![b"\x82\xb1\x82\xc6\x82\xb2\x82\xc6".to_vec()]
    );

    let mut two = ruby_line();
    two.extend_from_slice(b"_t!250,02,01,\x82\xb5\x82\xdc/\x82\xa0");
    assert_eq!(
        shinario_ruby_texts(&two),
        vec![
            b"\x82\xb1\x82\xc6\x82\xb2\x82\xc6".to_vec(),
            b"\x82\xb5\x82\xdc".to_vec(),
        ]
    );

    assert!(shinario_ruby_texts(b"\x81\x75\x82\xa0\x81\x76").is_empty());
    assert!(shinario_ruby_texts(b"_t!250,02,01,\x82\xb5\x82\xdc").is_empty());
}

#[test]
fn message_stream_drops_the_second_pass_and_the_ruby_but_keeps_a_repeated_name() {
    const NAME_BOX: usize = 0x5074f8;
    const MESSAGE_BOX: usize = 0x505e84;
    const RUBY_BOX: usize = 0x513f0c;
    const HOOK: usize = 0x7584_5230;

    let mut state = ShinarioFilterState::default();
    let name = b"\x81\x79\x83\x8c\x83\x6d\x81\x7a".to_vec();
    let line = ruby_line();
    let ruby = b"\x82\xb1\x82\xc6\x82\xb2\x82\xc6".to_vec();

    for _ in 0..3 {
        assert!(state.accept_message(NAME_BOX, (HOOK, NAME_BOX), &name));
        assert!(!state.accept_message(NAME_BOX, (HOOK, NAME_BOX), &name));

        assert!(state.accept_message(MESSAGE_BOX, (HOOK, MESSAGE_BOX), &line));
        assert!(!state.accept_message(MESSAGE_BOX, (HOOK, MESSAGE_BOX), &line));

        assert!(!state.accept_message(RUBY_BOX, (HOOK, RUBY_BOX), &ruby));
        assert!(!state.accept_message(RUBY_BOX, (HOOK, RUBY_BOX), &ruby));
    }

    assert!(state.accept_message(MESSAGE_BOX, (HOOK, MESSAGE_BOX), &name));
    assert!(state.accept_message(RUBY_BOX, (HOOK, RUBY_BOX), &name));
}

#[test]
fn a_line_with_two_rubies_is_drawn_as_one_string() {
    const MESSAGE_BOX: usize = 0x505e84;
    const RUBY_BOX: usize = 0x513f0c;
    const HOOK: usize = 0x7584_5230;

    let mut line = b"\x81\x75_t!250,02,01,\x82\xb5\x82\xdc/\x82\xa0\x81\x41".to_vec();
    line.extend_from_slice(b"_t!250,04,01,\x82\xb1\x82\xc6\x82\xb2\x82\xc6/\x82\xa2\x81\x76");
    assert_eq!(
        shinario_ruby_texts(&line),
        vec![
            b"\x82\xb5\x82\xdc".to_vec(),
            b"\x82\xb1\x82\xc6\x82\xb2\x82\xc6".to_vec(),
        ]
    );

    let mut state = ShinarioFilterState::default();
    assert!(state.accept_message(MESSAGE_BOX, (HOOK, MESSAGE_BOX), &line));

    let joined = b"\x82\xb5\x82\xdc\x82\xb1\x82\xc6\x82\xb2\x82\xc6".to_vec();
    assert!(!state.accept_message(RUBY_BOX, (HOOK, RUBY_BOX), &joined));
}

#[test]
fn modern_gdi_return_is_resolved_from_code_signature() {
    let signature = BytePattern::parse(
        "8b 44 24 40 8b 4c 24 44 8d 54 24 14 52 50 8d 86 18 06 00 00 50 51 ff 15 ?? ?? ?? ??",
    )
    .unwrap();
    let mut bytes = vec![0x90; 16];
    bytes.extend_from_slice(signature.bytes());
    bytes.push(0x90);
    let range = crate::engine::ScanRange::new(0x430000, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, [range]);
    assert_eq!(find_modern_gdi_return(&input), Some(0x430000 + 16 + 28));
}

static SHINARIO_DISPATCH2_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn reset_shinario_dispatch2_data() {
    *SHINARIO_DISPATCH2_DATA.lock().unwrap() = Vec::new();
}

#[test]
fn dispatch_text2_scenario_role_truncates_to_the_old_length() {
    let _guard = SHINARIO_DISPATCH2_TEST_LOCK.lock().unwrap();
    reset_shinario_dispatch2_data();

    let mut buffer = vec![0u8; 0x28];
    buffer[..13].copy_from_slice(b"scenario text");
    let address = buffer.as_mut_ptr() as usize;

    let new_data = vec![b'A'; 40];
    let result = shinario_dispatch_text2(address, false, &new_data);

    let mut expected = vec![b'A'; 13];
    expected.push(0);
    assert_eq!(result, Some((address, expected.clone())));
    assert_eq!(
        *SHINARIO_DISPATCH2_DATA.lock().unwrap(),
        expected[..13].to_vec()
    );

    reset_shinario_dispatch2_data();
}

#[test]
fn dispatch_text2_name_role_truncates_to_0x20_capacity() {
    let _guard = SHINARIO_DISPATCH2_TEST_LOCK.lock().unwrap();
    reset_shinario_dispatch2_data();

    let mut buffer = vec![0u8; 0x28];
    buffer[..4].copy_from_slice(b"Name");
    buffer[0x20] = 0xaa;
    let address = buffer.as_mut_ptr() as usize;

    let new_data = vec![b'B'; 40];
    let result = shinario_dispatch_text2(address, false, &new_data);

    let mut expected = vec![b'B'; 0x20];
    expected.push(0);
    assert_eq!(result, Some((address, expected)));
    assert_eq!(*SHINARIO_DISPATCH2_DATA.lock().unwrap(), vec![b'B'; 0x1f]);

    reset_shinario_dispatch2_data();
}

#[test]
fn dispatch_text2_padding_space_prepends_two_spaces_for_ascii_lead_byte() {
    let _guard = SHINARIO_DISPATCH2_TEST_LOCK.lock().unwrap();
    reset_shinario_dispatch2_data();

    let mut buffer = vec![0u8; 0x28];
    buffer[..18].copy_from_slice(b"original text here");
    let address = buffer.as_mut_ptr() as usize;

    let new_data = b"Xtranslated";
    let result = shinario_dispatch_text2(address, true, new_data);
    let mut expected = b"  Xtranslated".to_vec();
    expected.push(0);
    assert_eq!(result, Some((address, expected)));

    reset_shinario_dispatch2_data();

    let sjis_new_data = [0x82, 0xa0];
    let result = shinario_dispatch_text2(address, true, &sjis_new_data);
    let mut expected = sjis_new_data.to_vec();
    expected.push(0);
    assert_eq!(result, Some((address, expected)));

    reset_shinario_dispatch2_data();
}

#[test]
fn dispatch_text2_skips_when_the_buffer_already_holds_the_last_written_data() {
    let _guard = SHINARIO_DISPATCH2_TEST_LOCK.lock().unwrap();
    reset_shinario_dispatch2_data();

    let mut buffer = vec![0u8; 0x28];
    buffer[..20].copy_from_slice(b"already written text");
    let address = buffer.as_mut_ptr() as usize;

    *SHINARIO_DISPATCH2_DATA.lock().unwrap() = b"already written text".to_vec();

    let result = shinario_dispatch_text2(address, false, b"different new text");
    assert_eq!(result, None);

    reset_shinario_dispatch2_data();
}

#[test]
fn dispatch_text2_skips_the_font_marker_text() {
    let _guard = SHINARIO_DISPATCH2_TEST_LOCK.lock().unwrap();
    reset_shinario_dispatch2_data();

    let mut buffer = vec![0u8; 0x28];
    buffer[..SHINARIO_FONT.len()].copy_from_slice(SHINARIO_FONT);
    let address = buffer.as_mut_ptr() as usize;

    let result = shinario_dispatch_text2(address, false, b"anything");
    assert_eq!(result, None);

    reset_shinario_dispatch2_data();
}

#[test]
fn next_text_finds_the_string_after_a_six_byte_zero_run() {
    let mut buffer = vec![b'A', b'B', 0, 0, 0, 0, 0, 0, b'C', b'D', 0];
    let address = buffer.as_mut_ptr() as usize;
    assert_eq!(shinario_next_text(address), Some(address + 8));
    assert!(shinario_is_text_list(address));
}

#[test]
fn next_text_is_none_without_a_six_byte_zero_run() {
    let mut buffer = vec![b'A', b'B', 0, b'C', b'D', 0];
    let address = buffer.as_mut_ptr() as usize;
    assert_eq!(shinario_next_text(address), None);
    assert!(!shinario_is_text_list(address));
}

#[cfg(target_arch = "x86")]
fn shinario_sentence_buffer() -> Vec<u8> {
    let mut buffer = vec![0u8; 0x28];
    buffer[1..6].copy_from_slice(b"Hello");
    buffer
}

#[cfg(target_arch = "x86")]
#[test]
fn embed_callback_backtracks_and_writes_the_scenario_text_in_place() {
    let _guard = SHINARIO_DISPATCH2_TEST_LOCK.lock().unwrap();
    reset_shinario_dispatch2_data();

    let mut sentence = shinario_sentence_buffer();
    let sentence_base = sentence.as_mut_ptr() as usize;
    let text_start = sentence_base + 1;

    let mut engine = vec![0u8; 0x60];
    engine[0x54..0x58].copy_from_slice(&(text_start as u32).to_le_bytes());

    let mut stack = [0usize; 4];
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.ebp = engine.as_mut_ptr() as usize;
    context.stack = stack.as_mut_ptr();

    let config = HookConfig::shinario_scenario(30);
    let write = shinario_scenario_embed_callback(&config, &context, b"Bye").expect("write");

    let expected_text = vec![b' ', b' ', b'B', b'y', b'e', 0];
    assert_eq!(
        write.ops,
        vec![EmbedOp::InPlace {
            address: text_start,
            bytes: expected_text,
        }]
    );

    reset_shinario_dispatch2_data();
}

#[cfg(target_arch = "x86")]
#[test]
fn embed_callback_rewrites_char_address_for_wide_and_thin_last_glyph() {
    let _guard = SHINARIO_DISPATCH2_TEST_LOCK.lock().unwrap();

    let translated: &[u8] = &[0x82, 0xa0];
    let expected_text = vec![0x82, 0xa0, 0x20, 0x81, 0x40, 0];

    for (diff, expected_char) in [(2usize, vec![0x82u8, 0xa0]), (1, vec![0x82, 0])] {
        reset_shinario_dispatch2_data();

        let mut sentence = shinario_sentence_buffer();
        let sentence_base = sentence.as_mut_ptr() as usize;
        let text_start = sentence_base + 1;
        let text_address = text_start + diff;

        let mut engine = vec![0u8; 0x60];
        engine[0x54..0x58].copy_from_slice(&(text_address as u32).to_le_bytes());

        let mut char_buf = [0u8; 2];
        let mut stack = [0usize; 4];
        stack[2] = char_buf.as_mut_ptr() as usize;

        let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
        context.ebp = engine.as_mut_ptr() as usize;
        context.stack = stack.as_mut_ptr();

        let config = HookConfig::shinario_scenario(30);
        let write = shinario_scenario_embed_callback(&config, &context, translated)
            .unwrap_or_else(|| panic!("write for diff={diff}"));

        assert_eq!(
            write.ops,
            vec![
                EmbedOp::InPlace {
                    address: text_start,
                    bytes: expected_text.clone(),
                },
                EmbedOp::InPlace {
                    address: char_buf.as_mut_ptr() as usize,
                    bytes: expected_char.clone(),
                },
            ],
            "diff={diff}"
        );
    }

    reset_shinario_dispatch2_data();
}

#[cfg(target_arch = "x86")]
#[test]
fn embed_callback_returns_none_for_a_text_list() {
    let _guard = SHINARIO_DISPATCH2_TEST_LOCK.lock().unwrap();
    reset_shinario_dispatch2_data();

    let mut sentence = vec![0u8; 0x28];
    sentence[1] = b'A';
    sentence[2] = b'B';
    sentence[9] = b'C';
    sentence[10] = b'D';
    let sentence_base = sentence.as_mut_ptr() as usize;
    let text_start = sentence_base + 1;

    let mut engine = vec![0u8; 0x60];
    engine[0x54..0x58].copy_from_slice(&(text_start as u32).to_le_bytes());
    let mut stack = [0usize; 4];
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.ebp = engine.as_mut_ptr() as usize;
    context.stack = stack.as_mut_ptr();

    let config = HookConfig::shinario_scenario(30);
    assert!(shinario_scenario_embed_callback(&config, &context, b"anything").is_none());

    reset_shinario_dispatch2_data();
}
