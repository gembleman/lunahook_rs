use super::*;
use crate::dyncodec::DynamicShiftJisCodec;

struct FakeCp932;

impl CodepageConverter for FakeCp932 {
    fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
        match codepage {
            932 => match bytes {
                [0x82, 0xa0] => Some(vec![0x3042]),
                [0x82, 0xa2] => Some(vec![0x3044]),
                [0x81, 0x40] => Some(vec![0x3000]),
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
                [0x3000] => vec![0x81, 0x40],
                [c] if *c <= 127 => vec![*c as u8],
                _ => vec![],
            },
            _ => text.iter().map(|&c| c as u8).collect(),
        }
    }
    fn get_acp(&self) -> u32 {
        932
    }
}

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

struct FakeEmbed {
    state_text: Vec<u16>,
    codepage: u32,
    detected_cp: u32,
    clear_text: bool,
    wait_time: u32,
    display_mode: DisplayMode,
    fast_skip_ignore: bool,
    host_connected: bool,
    flags: HookType,
    hp_codepage: u32,
    ascii: bool,
    line_separator: Vec<u16>,
    font_mask: HookFontType,
    selected_thread: bool,
    keys: (bool, bool, bool),
    signal_at_ms: u32,
    waits: std::sync::Mutex<Vec<(String, u32)>>,
    solved: std::sync::Mutex<Vec<HookFontType>>,
    codec: DynamicShiftJisCodec,
}

impl FakeEmbed {
    fn new() -> Self {
        Self {
            state_text: w("번역"),
            codepage: 0,
            detected_cp: 932,
            clear_text: false,
            wait_time: 250,
            display_mode: DisplayMode::Trans,
            fast_skip_ignore: false,
            host_connected: true,
            flags: HookType::CODEC_UTF16 | HookType::USING_STRING | HookType::EMBED_ABLE,
            hp_codepage: 0,
            ascii: false,
            line_separator: vec![],
            font_mask: HookFontType::empty(),
            selected_thread: true,
            keys: (false, false, false),
            signal_at_ms: 0,
            waits: std::sync::Mutex::new(Vec::new()),
            solved: std::sync::Mutex::new(Vec::new()),
            codec: DynamicShiftJisCodec::new(932),
        }
    }
    fn waits(&self) -> Vec<(String, u32)> {
        self.waits.lock().unwrap().clone()
    }
}

impl EmbedHost for FakeEmbed {
    fn shared_state(&self) -> EmbedSharedState<'_> {
        EmbedSharedState {
            codepage: self.codepage,
            clear_text: self.clear_text,
            text: &self.state_text,
            wait_time: self.wait_time,
            display_mode: self.display_mode,
            fast_skip_ignore: self.fast_skip_ignore,
            host_connected: self.host_connected,
        }
    }
    fn control_pressed(&self) -> bool {
        self.keys.0
    }
    fn shift_pressed(&self) -> bool {
        self.keys.1
    }
    fn return_pressed(&self) -> bool {
        self.keys.2
    }
    fn wait_event(&mut self, event_name: &str, timeout_ms: u32) -> bool {
        let total: u32 = self.waits.lock().unwrap().iter().map(|(_, ms)| *ms).sum();
        self.waits
            .lock()
            .unwrap()
            .push((event_name.to_string(), timeout_ms));

        total + timeout_ms >= self.signal_at_ms && self.signal_at_ms > 0
    }
    fn thread_selected(&self, _tp: ThreadParam) -> bool {
        self.selected_thread
    }
    fn solve_font(&mut self, embed_hook_font: HookFontType) {
        self.solved.lock().unwrap().push(embed_hook_font);
    }
    fn line_separator(&self) -> &[u16] {
        &self.line_separator
    }
    fn hook_flags(&self) -> HookType {
        self.flags
    }
    fn hp_codepage(&self) -> u32 {
        self.hp_codepage
    }
    fn hp_is_ascii(&self) -> bool {
        self.ascii
    }
    fn embed_hook_font(&self) -> HookFontType {
        self.font_mask
    }
    fn with_codec(
        &mut self,
        f: &mut dyn FnMut(&mut DynamicShiftJisCodec, &dyn CodepageConverter) -> FilterBuffer,
    ) -> FilterBuffer {
        f(&mut self.codec, &FakeCp932)
    }
    fn converter(&self) -> &dyn CodepageConverter {
        &FakeCp932
    }
    fn detected_codepage(&self) -> u32 {
        self.detected_cp
    }
    fn process_id(&self) -> u32 {
        4321
    }
}

#[test]
fn notify_event_name_hashes_the_wide_origin_bytes() {
    let origin = w("あ");

    let expected = djb2_n2(&[0x42, 0x30], DJB2_HASH0);
    assert_eq!(
        notify_event_name(77, &origin),
        format!("LUNA_NOTIFY.77.{expected}")
    );
}

#[test]
fn translate_cache_memoizes_by_texthash() {
    let mut cache = TranslateCache::new();
    assert!(cache.is_empty());
    let data = b"hello";
    assert!(!check_translated_ok(data, &cache));
    cache.insert(texthash(data), w("번역"));
    assert!(check_translated_ok(data, &cache));
    assert_eq!(cache.find(texthash(data)), Some(w("번역").as_slice()));

    let big = vec![b'x'; 1001];
    assert!(check_translated_ok(&big, &cache));

    let edge = vec![b'y'; 1000];
    assert!(!check_translated_ok(&edge, &cache));
}

#[test]
fn wait_for_event_slices_and_gates() {
    let mut waits = 0;
    let ok = wait_for_event(
        250,
        "evt",
        &mut (),
        |()| true,
        |(), name, ms| {
            waits += 1;
            assert_eq!(name, "evt");
            assert_eq!(ms, 100);
            true
        },
    );
    assert!(ok);
    assert_eq!(waits, 1);

    let mut calls: Vec<u32> = Vec::new();
    let ok = wait_for_event(
        250,
        "evt",
        &mut (),
        |()| true,
        |(), _, ms| {
            calls.push(ms);
            false
        },
    );
    assert!(!ok);
    assert_eq!(calls, vec![100, 100, 50]);

    let mut polls = 0;
    let ok = wait_for_event(
        250,
        "evt",
        &mut (),
        |()| {
            polls += 1;
            false
        },
        |(), _, _| panic!("must not wait"),
    );
    assert!(!ok);
    assert_eq!(polls, 1);
}

#[test]
fn solve_font_arms_the_selected_hooks_once_each() {
    struct Recorder {
        flags: std::sync::Mutex<Vec<&'static str>>,
        patch: Option<fn()>,
    }
    impl FontAttachHost for Recorder {
        fn set_disable_font_switch(&mut self) {
            self.flags.lock().unwrap().push("disable_switch");
        }
        fn attach_function(&mut self, flags: HookFontType) {
            self.flags.lock().unwrap().push("attach");
            let _ = flags;
        }
        fn set_disable_mbwc(&mut self) {
            self.flags.lock().unwrap().push("mbwc");
        }
        fn set_disable_wcmb(&mut self) {
            self.flags.lock().unwrap().push("wcmb");
        }
        fn take_patch_fun(&mut self) -> Option<fn()> {
            self.patch.take()
        }
        fn set_dont_detach(&mut self) {
            self.flags.lock().unwrap().push("dont_detach");
        }
        fn patch_fun_ptrs_patch_once(&mut self) {
            self.flags.lock().unwrap().push("patch_once");
        }
    }
    fn noop() {}
    let mut rec = Recorder {
        flags: std::sync::Mutex::new(Vec::new()),
        patch: Some(noop),
    };
    solve_font(
        &mut rec,
        HookFontType::DISABLE_FONT_SWITCH
            | HookFontType::F_GET_GLYPH_OUTLINE_A
            | HookFontType::F_MULTIBYTE_TO_WIDE_CHAR,
    );
    assert_eq!(
        *rec.flags.lock().unwrap(),
        vec![
            "disable_switch",
            "attach",
            "mbwc",
            "dont_detach",
            "patch_once"
        ]
    );

    solve_font(&mut rec, HookFontType::F_TEXTOUT_A);
    assert_eq!(
        *rec.flags.lock().unwrap(),
        vec![
            "disable_switch",
            "attach",
            "mbwc",
            "dont_detach",
            "patch_once",
            "attach",
            "patch_once"
        ]
    );
}

#[test]
fn wait_for_notify_bails_before_waiting_when_not_embeddable() {
    let mut host = FakeEmbed::new();
    host.ascii = true;
    host.detected_cp = 0;
    host.codepage = 0;

    let out = wait_for_notify(
        &mut host,
        ThreadParam::default(),
        b"a\xffc",
        &mut TranslateCache::new(),
    );
    assert!(matches!(out, WaitForNotifyOutcome::PassThrough));
    assert!(host.waits().is_empty());

    let mut host = FakeEmbed::new();
    host.keys = (true, false, false);
    host.fast_skip_ignore = true;
    let out = wait_for_notify(
        &mut host,
        ThreadParam::default(),
        b"abc",
        &mut TranslateCache::new(),
    );
    assert!(matches!(out, WaitForNotifyOutcome::PassThrough));
    assert!(host.waits().is_empty());
}

#[test]
fn wait_for_notify_falls_back_to_utf8_for_an_all_ascii_buffer() {
    let mut host = FakeEmbed::new();
    host.flags = HookType::USING_STRING | HookType::EMBED_ABLE;
    host.ascii = true;
    host.detected_cp = 0;
    host.codepage = 0;
    host.hp_codepage = 0;
    host.signal_at_ms = 10;

    let out = wait_for_notify(
        &mut host,
        ThreadParam::default(),
        b"abc",
        &mut TranslateCache::new(),
    );
    assert!(
        !host.waits().is_empty(),
        "ascii fallback must still notify the host instead of passing through"
    );
    match out {
        WaitForNotifyOutcome::Translated(bytes) => {
            let expected: Vec<u8> = host.state_text.iter().map(|&c| c as u8).collect();
            assert_eq!(bytes, expected);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn wait_for_notify_clear_text_fast_path_reports_the_filler() {
    let mut host = FakeEmbed::new();
    host.clear_text = true;
    let out = wait_for_notify(
        &mut host,
        ThreadParam::default(),
        b"abc",
        &mut TranslateCache::new(),
    );
    assert!(matches!(out, WaitForNotifyOutcome::ClearText));
    assert!(host.waits().is_empty());
}

#[test]
fn clear_text_filler_matches_cp932_ascii_rule() {
    let flags = HookType::USING_STRING | HookType::EMBED_ABLE;
    assert_eq!(clear_text_filler(flags, 932), b" \x81\x40");
    assert_eq!(clear_text_filler(flags, 65001), b" ");
    assert_eq!(clear_text_filler(flags | HookType::CODEC_UTF16, 932), b" ");
}

#[test]
fn wait_for_notify_casts_the_translation_back() {
    let mut host = FakeEmbed::new();
    host.signal_at_ms = 150;
    let mut cache = TranslateCache::new();
    let buff = b"\xa0\x30\xa2\x30";
    let out = wait_for_notify(&mut host, ThreadParam::default(), buff, &mut cache);
    match out {
        WaitForNotifyOutcome::Translated(bytes) => {
            let translated = host.state_text.clone();
            let expected: Vec<u8> = translated.iter().flat_map(|u| u.to_le_bytes()).collect();
            assert_eq!(bytes, expected);
        }
        other => panic!("{other:?}"),
    }
    let waits = host.waits();
    assert_eq!(waits.len(), 2, "{waits:?}");
    assert!(waits[0].0.starts_with("LUNA_NOTIFY.4321."), "{waits:?}");
    assert_eq!(waits[0].1, 100);
    assert_eq!(waits[1].1, 100);

    let out = wait_for_notify(&mut host, ThreadParam::default(), buff, &mut cache);
    assert!(matches!(out, WaitForNotifyOutcome::Translated(_)));
    assert_eq!(host.waits().len(), 2);
}

#[test]
fn wait_for_notify_times_out_into_passthrough() {
    let mut host = FakeEmbed::new();
    host.signal_at_ms = 0;
    let out = wait_for_notify(
        &mut host,
        ThreadParam::default(),
        b"ab",
        &mut TranslateCache::new(),
    );
    assert!(matches!(out, WaitForNotifyOutcome::PassThrough));
    assert_eq!(host.waits().len(), 3);
}

#[test]
fn wait_for_notify_applies_separator_displaymode_and_solvefont() {
    let mut host = FakeEmbed::new();
    host.signal_at_ms = 10;
    host.line_separator = w("<br>");
    host.state_text = w("번<br>역");
    host.display_mode = DisplayMode::OriTrans;
    host.font_mask = HookFontType::F_GET_GLYPH_OUTLINE_A;
    let origin = w("あい");
    let mut buff = Vec::new();
    for unit in &origin {
        buff.extend_from_slice(&unit.to_le_bytes());
    }
    let out = wait_for_notify(
        &mut host,
        ThreadParam::default(),
        &buff,
        &mut TranslateCache::new(),
    );
    match out {
        WaitForNotifyOutcome::Translated(bytes) => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect();

            assert_eq!(units, w("あい 번<br>역"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        *host.solved.lock().unwrap(),
        vec![HookFontType::F_GET_GLYPH_OUTLINE_A]
    );
}

#[test]
fn display_mode_wire_values_map_to_modes() {
    assert_eq!(display_mode_from_wire(0), DisplayMode::Trans);
    assert_eq!(display_mode_from_wire(1), DisplayMode::OriTrans);
    assert_eq!(display_mode_from_wire(2), DisplayMode::TransOri);
    assert_eq!(display_mode_from_wire(3), DisplayMode::Ori);
    assert_eq!(display_mode_from_wire(99), DisplayMode::Trans);
}

#[test]
fn wait_for_notify_ori_mode_keeps_original_and_runs_solvefont() {
    let mut host = FakeEmbed::new();
    host.signal_at_ms = 10;
    host.state_text = w("번역");
    host.display_mode = DisplayMode::Ori;
    host.font_mask = HookFontType::F_GET_GLYPH_OUTLINE_A;
    let mut buff = Vec::new();
    for unit in w("あい") {
        buff.extend_from_slice(&unit.to_le_bytes());
    }
    let out = wait_for_notify(
        &mut host,
        ThreadParam::default(),
        &buff,
        &mut TranslateCache::new(),
    );
    assert!(matches!(out, WaitForNotifyOutcome::PassThrough));
    assert!(host.waits().is_empty());
    assert_eq!(
        *host.solved.lock().unwrap(),
        vec![HookFontType::F_GET_GLYPH_OUTLINE_A]
    );
}

#[test]
fn wait_for_notify_unparseable_buffer_passes_through() {
    let mut host = FakeEmbed::new();
    host.signal_at_ms = 10;

    host.flags = HookType::USING_STRING | HookType::EMBED_ABLE;
    let out = wait_for_notify(
        &mut host,
        ThreadParam::default(),
        b"\xff\xff\xff",
        &mut TranslateCache::new(),
    );
    assert!(matches!(out, WaitForNotifyOutcome::PassThrough));
    assert!(host.waits().is_empty());
}

#[test]
fn display_mode_orders_origin_and_translation() {
    let origin = w("원문");
    assert_eq!(
        apply_display_mode(w("번역"), &origin, DisplayMode::Trans),
        w("번역")
    );
    assert_eq!(
        apply_display_mode(w("번역"), &origin, DisplayMode::OriTrans),
        w("원문 번역")
    );
    assert_eq!(
        apply_display_mode(w("번역"), &origin, DisplayMode::TransOri),
        w("번역 원문")
    );
}

#[test]
fn always_insert_spaces_skips_non_printable() {
    assert_eq!(always_insert_spaces(&w("A大")), w("A 大 "));
    assert_eq!(
        always_insert_spaces(&[b'\n' as u16, b'\t' as u16]),
        [b'\n' as u16, b'\t' as u16]
    );
    assert_eq!(always_insert_spaces(&[]), []);
}

#[test]
fn char_encodable_round_trips_through_the_codepage() {
    let convert = FakeCp932;

    assert!(char_encodable(b'A' as u16, 932, &convert));

    assert!(char_encodable(0x3042, 932, &convert));

    assert!(!char_encodable(0x2603, 932, &convert));
}

#[test]
fn insert_spaces_after_unencodable_only_spaces_bad_chars() {
    let convert = FakeCp932;

    let text = w("Aあ☃");
    assert_eq!(
        insert_spaces_after_unencodable(&text, 932, &convert),
        w("Aあ☃ ")
    );
    assert_eq!(
        insert_spaces_after_unencodable(&w("Aあ"), 932, &convert),
        w("Aあ")
    );
}

#[test]
fn adjust_spaces_dispatches_on_the_embed_flags() {
    let convert = FakeCp932;
    let text = w("Aあ☃");

    assert_eq!(adjust_spaces(&text, HookType::empty(), 932, &convert), text);

    assert_eq!(
        adjust_spaces(&text, HookType::EMBED_INSERT_SPACE_ALWAYS, 932, &convert),
        w("A あ ☃ ")
    );

    assert_eq!(
        adjust_spaces(
            &text,
            HookType::EMBED_INSERT_SPACE_AFTER_UNENCODABLE,
            932,
            &convert
        ),
        w("Aあ☃ ")
    );

    assert_eq!(
        adjust_spaces(
            &text,
            HookType::EMBED_INSERT_SPACE_ALWAYS | HookType::EMBED_INSERT_SPACE_AFTER_UNENCODABLE,
            932,
            &convert
        ),
        w("A あ ☃ ")
    );
}

#[test]
fn parse_newline_separator_replaces_on_wide_and_ansi_not_utf32() {
    let mut buf = FilterBuffer::from_utf16(&w("A\\rB\\rC"));
    parse_newline_separator(&mut buf, &w("\\r"), HookType::CODEC_UTF16);
    assert_eq!(buf.as_utf16(), w("A\nB\nC"));

    let mut buf = FilterBuffer::from_bytes(b"a\\rb");
    parse_newline_separator(&mut buf, &w("\\r"), HookType::empty());
    assert_eq!(buf.as_bytes(), b"a\nb");

    let mut buf = FilterBuffer::from_bytes(&[b'X', 0, 0, 0, b'\\', b'r', 0, 0]);
    parse_newline_separator(&mut buf, &w("\\r"), HookType::CODEC_UTF32);
    assert_eq!(buf.as_bytes(), &[b'X', 0, 0, 0, b'\\', b'r', 0, 0]);

    let mut buf = FilterBuffer::from_bytes(b"a\\rb");
    parse_newline_separator(&mut buf, &[], HookType::CODEC_UTF16);
    assert_eq!(buf.as_bytes(), b"a\\rb");
}

#[test]
fn texthash_accumulates_and_shifts_per_byte() {
    assert_eq!(texthash(&[]), 0);

    assert_eq!(texthash(&[0x41]), 0x82);

    assert_eq!(texthash(&[0x41, 0x42]), 0x188);
}

#[test]
fn djb2_n2_matches_the_reference_formula() {
    let empty = djb2_n2(&[], DJB2_HASH0);
    assert_eq!(empty, 5381);

    assert_eq!(djb2_n2(b"a", DJB2_HASH0), 5381 * 33 + 0x61);

    let one = 5381u64.wrapping_mul(33).wrapping_add(0x61);
    assert_eq!(
        djb2_n2(b"ab", DJB2_HASH0),
        one.wrapping_mul(33).wrapping_add(0x62)
    );

    assert_eq!(
        djb2_n2(b"ab", 7),
        7u64.wrapping_mul(33)
            .wrapping_add(0x61)
            .wrapping_mul(33)
            .wrapping_add(0x62)
    );

    assert_eq!(djb2_n2(b"test", DJB2_HASH0), 6_385_723_493);
}

#[test]
fn cast_back_picks_the_codec_branch_and_codepage() {
    let convert = FakeCp932;
    let mut codec = DynamicShiftJisCodec::new(932);

    let buf = cast_back(
        HookType::CODEC_UTF16,
        0,
        932,
        false,
        &w("ABC"),
        None,
        &convert,
    );
    assert_eq!(buf.as_utf16(), w("ABC"));

    let text = [0x3042u16, 0xd83d, 0xde00, 0x41];
    let buf = cast_back(HookType::CODEC_UTF32, 0, 932, false, &text, None, &convert);
    let mut expect = Vec::new();
    expect.extend_from_slice(&0x3042u32.to_le_bytes());
    expect.extend_from_slice(&0x1f600u32.to_le_bytes());
    expect.extend_from_slice(&0x41u32.to_le_bytes());
    assert_eq!(buf.as_bytes(), &expect[..]);

    let buf = cast_back(
        HookType::empty(),
        932,
        932,
        false,
        &[0x3042],
        None,
        &convert,
    );
    assert_eq!(buf.as_bytes(), &[0x82, 0xa0]);

    let buf = cast_back(
        HookType::EMBED_DYNA_SJIS,
        932,
        932,
        false,
        &[0x2603],
        Some(&mut codec),
        &convert,
    );
    assert_eq!(buf.len(), 2, "dynamic pair assigned");
    assert_ne!(buf.as_bytes()[0], 0);

    let buf = cast_back(
        HookType::EMBED_DYNA_SJIS,
        932,
        932,
        true,
        &[0x2603],
        None,
        &convert,
    );
    assert_eq!(buf.as_bytes(), &[]);
}

#[test]
fn thread_selection_and_embed_gate() {
    let tp = ThreadParam {
        process_id: 1,
        addr: 2,
        ctx: 3,
        ctx2: 4,
    };
    let other = ThreadParam {
        process_id: 9,
        ..tp
    };
    assert!(!thread_selected(&[], tp));
    assert!(thread_selected(&[(true, tp), (true, other)], tp));
    assert!(thread_selected(&[(true, other), (true, tp)], tp));
    assert!(!thread_selected(&[(false, tp)], tp), "use == false");
    assert!(!thread_selected(&[(true, other)], tp), "tp mismatch");

    assert!(pause_key_held(true, false, false));
    assert!(pause_key_held(false, true, false));
    assert!(
        !pause_key_held(false, true, true),
        "shift+enter is not pause"
    );
    assert!(!pause_key_held(false, false, false));

    assert!(embed_able(true, true, false, false));
    assert!(!embed_able(false, true, false, false), "host disconnected");
    assert!(!embed_able(true, false, false, false), "not selected");
    assert!(
        embed_able(true, true, true, false),
        "paused, not fast-skipped"
    );
    assert!(
        !embed_able(true, true, true, true),
        "paused + fastskipignore"
    );
    assert!(
        embed_able(true, true, false, true),
        "not paused ignores the flag"
    );
}

#[test]
fn embed_length_gate_and_terminator_width_follow_the_codec() {
    assert!(!embed_length_gate(HookType::CODEC_UTF16, 2));
    assert!(embed_length_gate(HookType::CODEC_UTF16, 3));
    assert!(!embed_length_gate(HookType::empty(), 2));
    assert!(embed_length_gate(HookType::empty(), 3));

    assert!(!embed_length_gate(HookType::CODEC_UTF32, 4));
    assert!(embed_length_gate(HookType::CODEC_UTF32, 5));

    assert_eq!(embed_terminator_width(HookType::CODEC_UTF32), 4);
    assert_eq!(embed_terminator_width(HookType::CODEC_UTF16), 2);
    assert_eq!(embed_terminator_width(HookType::empty()), 1);
}

#[test]
fn translated_ok_covers_size_and_cache_hit() {
    assert!(translated_ok(1001, false));
    assert!(!translated_ok(500, false));
    assert!(translated_ok(500, true));
    assert!(translated_ok(0, true));
}

#[test]
fn embed_plan_decides_wait_and_flag_per_send() {
    assert_eq!(
        embed_plan(HookType::CODEC_UTF16, 100, false),
        EmbedPlan {
            wait: false,
            keep_embed_able: true,
        }
    );
    let embedded = HookType::CODEC_UTF16 | HookType::EMBED_ABLE;

    assert_eq!(
        embed_plan(embedded, 2, false),
        EmbedPlan {
            wait: false,
            keep_embed_able: false,
        }
    );

    assert_eq!(
        embed_plan(embedded, 100, true),
        EmbedPlan {
            wait: true,
            keep_embed_able: false,
        }
    );

    assert_eq!(
        embed_plan(embedded, 100, false),
        EmbedPlan {
            wait: true,
            keep_embed_able: true,
        }
    );
}

#[test]
fn has_embed_write_back_gates_on_direct_read_char_and_string_flags() {
    let using_string = HookType::USING_STRING | HookType::EMBED_ABLE;

    assert!(
        !has_embed_write_back(using_string, true, false, 0),
        "DIRECT_READ never writes back"
    );
    assert!(
        !has_embed_write_back(HookType::USING_CHAR | HookType::EMBED_ABLE, false, false, 0),
        "USING_CHAR never writes back"
    );
    assert!(
        !has_embed_write_back(HookType::EMBED_ABLE, false, false, 0),
        "no USING_STRING never writes back"
    );
}

#[test]
fn has_embed_write_back_ignores_text_fun_like_the_original() {
    let using_string = HookType::USING_STRING | HookType::EMBED_ABLE;

    assert!(has_embed_write_back(
        using_string | HookType::EMBED_AFTER_NEW,
        false,
        false,
        0
    ));
    assert!(has_embed_write_back(
        using_string | HookType::EMBED_AFTER_OVERWRITE,
        false,
        false,
        0
    ));
}

#[test]
fn has_embed_write_back_embed_fun_wins_over_after_flags_and_padding() {
    let using_string = HookType::USING_STRING | HookType::EMBED_ABLE;

    assert!(has_embed_write_back(using_string, false, true, 7));
    assert!(has_embed_write_back(
        using_string | HookType::EMBED_AFTER_NEW,
        false,
        true,
        7
    ));

    assert!(!has_embed_write_back(
        using_string | HookType::EMBED_AFTER_NEW,
        false,
        false,
        1
    ));
    assert!(has_embed_write_back(
        using_string | HookType::EMBED_AFTER_NEW,
        false,
        false,
        0
    ));

    assert!(has_embed_write_back(
        using_string | HookType::EMBED_AFTER_OVERWRITE,
        false,
        false,
        7
    ));

    assert!(!has_embed_write_back(using_string, false, false, 0));
}

#[test]
fn embed_after_new_sizes_and_zero_pads() {
    assert_eq!(embed_after_new_size(10, 4, 2), 10);
    assert_eq!(embed_after_new_size(4, 10, 2), 12);

    let buf = embed_after_new(b"ABCD", 12, 2);
    assert_eq!(buf.len(), 12);
    assert_eq!(&buf[..4], b"ABCD");
    assert!(buf[4..].iter().all(|&b| b == 0));

    assert_eq!(embed_after_new(b"AB", 2, 4).len(), 6);
}

#[test]
fn embed_after_overwrite_zeroes_then_copies_then_restores_terminator() {
    let mut dst = *b"12345";
    embed_after_overwrite(&mut dst, b"AB", 2);

    assert_eq!(&dst, b"AB\0\0\0");

    let mut dst = *b"123";
    embed_after_overwrite(&mut dst, b"ABCDEF", 1);
    assert_eq!(&dst[..2], b"AB");
    assert_eq!(dst[2], 0);

    let mut dst = *b"12345";
    embed_after_overwrite(&mut dst, b"A\0B", 2);
    assert_eq!(&dst[..3], *b"A\0B");
    assert_eq!(&dst[3..], *b"\0\0");
}

#[test]
fn hook_return_retargets_and_marks_the_old_hook_empty() {
    let mut p = RawHookParam::new(0x1000);
    p.hook_type = (HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::HOOK_RETURN).bits();
    p.emu_addr = 0x1234;
    p.hook_type |= (HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET).bits();
    p.module[..4].copy_from_slice(&[b'g' as u16, b'a' as u16, b'm' as u16, b'e' as u16]);
    p.function[..3].copy_from_slice(b"fun");
    p.name[..4].copy_from_slice(b"Hook");
    p.name[4] = 0;

    let (next, old) = hook_return(&p, 0x9000);

    let next_flags = HookType::from_bits_truncate(next.hook_type);
    assert_eq!(next.address, 0x9000);
    assert!(!next_flags.intersects(HookType::HOOK_RETURN));
    assert!(!next_flags.intersects(HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET));
    assert!(!next_flags.intersects(HookType::HOOK_EMPTY));
    assert_eq!(next.emu_addr, 0);
    assert_eq!(next.function, [0u8; 120]);
    assert_eq!(next.module, [0u16; 120]);
    assert_eq!(&next.name[..11], b"Hook_Return");
    assert_eq!(next.name[11], 0);

    let old_flags = HookType::from_bits_truncate(old.hook_type);
    assert!(old_flags.intersects(HookType::HOOK_EMPTY));

    let mut p = RawHookParam::new(0);
    p.name = [b'A'; 60];
    let (next, _) = hook_return(&p, 0x1);
    assert_eq!(next.name, [0u8; 60], "strcat_s overflow zeroes the name");

    let mut p = RawHookParam::new(0);
    p.name[..52].fill(b'A');
    p.name[52] = 0;
    let (next, _) = hook_return(&p, 0x1);
    assert_eq!(&next.name[52..59], b"_Return");
    assert_eq!(next.name[59], 0);
}

#[test]
fn effective_embed_able_flags_only_moves_when_overridden() {
    let with_able = HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::EMBED_ABLE;
    let without_able = HookType::USING_STRING | HookType::CODEC_UTF16;

    assert_eq!(effective_embed_able_flags(with_able, None), with_able);
    assert_eq!(effective_embed_able_flags(without_able, None), without_able);

    assert_eq!(
        effective_embed_able_flags(with_able, Some(false)),
        without_able
    );
    assert_eq!(
        effective_embed_able_flags(without_able, Some(false)),
        without_able
    );

    assert_eq!(
        effective_embed_able_flags(without_able, Some(true)),
        with_able
    );
    assert_eq!(effective_embed_able_flags(with_able, Some(true)), with_able);
}

#[test]
fn embed_able_override_slot_set_take_and_peek() {
    assert_eq!(take_embed_able_override(), None, "새 스레드는 빈 슬롯");
    assert_eq!(peek_embed_able_override(), None);

    set_embed_able_override(true);
    assert_eq!(
        peek_embed_able_override(),
        Some(true),
        "peek은 소비하지 않는다"
    );
    assert_eq!(peek_embed_able_override(), Some(true));

    assert_eq!(
        take_embed_able_override(),
        Some(true),
        "take는 값을 반환한다"
    );
    assert_eq!(peek_embed_able_override(), None, "take 뒤에는 비어 있다");

    set_embed_able_override(false);
    assert_eq!(peek_embed_able_override(), Some(false));
    let _ = take_embed_able_override();
    assert_eq!(peek_embed_able_override(), None);
}
