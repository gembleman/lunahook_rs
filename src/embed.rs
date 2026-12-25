use crate::dyncodec::{CodepageConverter, DynamicShiftJisCodec};
use crate::filters::FilterBuffer;
use crate::params::{HookType, RawHookParam};
use crate::protocol::ThreadParam;
use bitflags::bitflags;

bitflags! {

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
    pub struct HookFontType: u32 {
        const DISABLE_FONT_SWITCH = 1 << 0;
        const F_CREATE_FONT_A = 1 << 1;
        const F_CREATE_FONT_W = 1 << 2;
        const F_CREATE_FONT_INDIRECT_A = 1 << 3;
        const F_CREATE_FONT_INDIRECT_W = 1 << 4;
        const F_GET_GLYPH_OUTLINE_A = 1 << 5;
        const F_GET_GLYPH_OUTLINE_W = 1 << 6;
        const F_GET_TEXT_EXTENT_POINT32_A = 1 << 7;
        const F_GET_TEXT_EXTENT_POINT32_W = 1 << 8;
        const F_GET_TEXT_EXTENT_EX_POINT_A = 1 << 9;
        const F_GET_TEXT_EXTENT_EX_POINT_W = 1 << 10;
        const F_TEXTOUT_A = 1 << 11;
        const F_TEXTOUT_W = 1 << 12;
        const F_EXTTEXTOUT_A = 1 << 13;
        const F_EXTTEXTOUT_W = 1 << 14;
        const F_DRAWTEXT_A = 1 << 15;
        const F_DRAWTEXT_W = 1 << 16;
        const F_DRAWTEXT_EX_A = 1 << 17;
        const F_DRAWTEXT_EX_W = 1 << 18;
        const F_CHARNEXT_A = 1 << 19;
        const F_CHARPREV_A = 1 << 20;
        const F_MULTIBYTE_TO_WIDE_CHAR = 1 << 21;
        const F_WIDE_CHAR_TO_MULTIBYTE = 1 << 22;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisplayMode {
    Trans,

    OriTrans,

    TransOri,

    Ori,
}

pub fn display_mode_from_wire(value: u32) -> DisplayMode {
    match value {
        1 => DisplayMode::OriTrans,
        2 => DisplayMode::TransOri,
        3 => DisplayMode::Ori,
        _ => DisplayMode::Trans,
    }
}

pub fn apply_display_mode(mut translate: Vec<u16>, origin: &[u16], mode: DisplayMode) -> Vec<u16> {
    match mode {
        DisplayMode::Trans => translate,
        DisplayMode::Ori => origin.to_vec(),
        DisplayMode::OriTrans => {
            let mut joined = origin.to_vec();
            joined.push(b' ' as u16);
            joined.append(&mut translate);
            joined
        }
        DisplayMode::TransOri => {
            translate.push(b' ' as u16);
            translate.extend_from_slice(origin);
            translate
        }
    }
}

pub fn always_insert_spaces(text: &[u16]) -> Vec<u16> {
    let mut ret = Vec::with_capacity(text.len() * 2);
    for &c in text {
        ret.push(c);
        if c >= 32 {
            ret.push(b' ' as u16);
        }
    }
    ret
}

pub fn char_encodable(ch: u16, codepage: u32, convert: &dyn CodepageConverter) -> bool {
    if ch <= 127 {
        return true;
    }
    let bytes = convert.from_wide(codepage, &[ch]);
    convert
        .to_wide(codepage, &bytes)
        .is_some_and(|re| re.as_slice() == [ch])
}

pub fn insert_spaces_after_unencodable(
    text: &[u16],
    codepage: u32,
    convert: &dyn CodepageConverter,
) -> Vec<u16> {
    let mut ret = Vec::with_capacity(text.len() * 2);
    for &c in text {
        ret.push(c);
        if !char_encodable(c, codepage, convert) {
            ret.push(b' ' as u16);
        }
    }
    ret
}

pub fn adjust_spaces(
    text: &[u16],
    flags: HookType,
    codepage: u32,
    convert: &dyn CodepageConverter,
) -> Vec<u16> {
    if flags.intersects(HookType::EMBED_INSERT_SPACE_ALWAYS) {
        always_insert_spaces(text)
    } else if flags.intersects(HookType::EMBED_INSERT_SPACE_AFTER_UNENCODABLE) {
        insert_spaces_after_unencodable(text, codepage, convert)
    } else {
        text.to_vec()
    }
}

pub fn parse_newline_separator(buf: &mut FilterBuffer, line_separator: &[u16], flags: HookType) {
    if line_separator.is_empty() {
        return;
    }
    if flags.intersects(HookType::CODEC_UTF16) {
        crate::filters::string_char_replacer_utf16(buf, line_separator, b'\n' as u16);
    } else if flags.intersects(HookType::CODEC_UTF32) {
    } else {
        let bytes = crate::stringutils::wcasta(line_separator);
        crate::filters::string_char_replacer_bytes(buf, &bytes, b'\n');
    }
}

pub fn texthash(data: &[u8]) -> u64 {
    let mut sum = 0u64;
    for &byte in data {
        sum = sum.wrapping_add(byte as u64);
        sum = sum.wrapping_shl(1);
    }
    sum
}

pub const DJB2_HASH0: u64 = 5381;

pub fn djb2_n2(bytes: &[u8], hash: u64) -> u64 {
    let mut hash = hash;
    for &byte in bytes {
        hash = hash.wrapping_mul(33).wrapping_add(byte as u64);
    }
    hash
}

pub fn cast_back(
    flags: HookType,
    hp_codepage: u32,
    host_codepage: u32,
    normal: bool,
    translate: &[u16],
    codec: Option<&mut DynamicShiftJisCodec>,
    convert: &dyn CodepageConverter,
) -> FilterBuffer {
    if flags.intersects(HookType::CODEC_UTF16) {
        FilterBuffer::from_utf16(translate)
    } else if flags.intersects(HookType::CODEC_UTF32) {
        let t32 = crate::stringutils::utf16_to_utf32(translate);
        let mut bytes = Vec::with_capacity(t32.len() * 4);
        for unit in t32 {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        FilterBuffer::from_bytes(&bytes)
    } else {
        let dynamic_sjis = flags.intersects(HookType::EMBED_DYNA_SJIS) && !normal;
        let bytes = if dynamic_sjis {
            if let Some(codec) = codec {
                codec.encode_std(translate, convert).0
            } else {
                convert.from_wide(
                    resolve_codepage(flags, hp_codepage, host_codepage),
                    translate,
                )
            }
        } else {
            convert.from_wide(
                resolve_codepage(flags, hp_codepage, host_codepage),
                translate,
            )
        };
        FilterBuffer::from_bytes(&bytes)
    }
}

fn resolve_codepage(flags: HookType, hp_codepage: u32, host_codepage: u32) -> u32 {
    if hp_codepage != 0 {
        hp_codepage
    } else if flags.intersects(HookType::CODEC_UTF8) {
        crate::protocol::CP_UTF8
    } else {
        host_codepage
    }
}

pub fn thread_selected(embed_tps: &[(bool, ThreadParam)], tp: ThreadParam) -> bool {
    embed_tps
        .iter()
        .any(|(used, selected)| *used && *selected == tp)
}

thread_local! {
    static EMBED_ABLE_OVERRIDE: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
}

pub fn set_embed_able_override(embed_able: bool) {
    EMBED_ABLE_OVERRIDE.with(|slot| slot.set(Some(embed_able)));
}

pub fn take_embed_able_override() -> Option<bool> {
    EMBED_ABLE_OVERRIDE.with(|slot| slot.take())
}

pub fn peek_embed_able_override() -> Option<bool> {
    EMBED_ABLE_OVERRIDE.with(|slot| slot.get())
}

pub fn effective_embed_able_flags(flags: HookType, override_value: Option<bool>) -> HookType {
    match override_value {
        Some(true) => flags | HookType::EMBED_ABLE,
        Some(false) => flags & !HookType::EMBED_ABLE,
        None => flags,
    }
}

pub fn pause_key_held(control: bool, shift: bool, enter: bool) -> bool {
    control || (shift && !enter)
}

pub fn embed_able(
    host_connected: bool,
    thread_selected: bool,
    pause_key: bool,
    fast_skip_ignore: bool,
) -> bool {
    host_connected && thread_selected && (if pause_key { !fast_skip_ignore } else { true })
}

pub fn embed_length_gate(flags: HookType, size: usize) -> bool {
    let one_unit = if flags.intersects(HookType::CODEC_UTF32) {
        4
    } else {
        2
    };
    size > one_unit
}

pub fn embed_terminator_width(flags: HookType) -> usize {
    if flags.intersects(HookType::CODEC_UTF32) {
        4
    } else if flags.intersects(HookType::CODEC_UTF16) {
        2
    } else {
        1
    }
}

pub fn translated_ok(size: usize, hash_cached: bool) -> bool {
    size > 1000 || hash_cached
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmbedPlan {
    pub wait: bool,

    pub keep_embed_able: bool,
}

pub fn embed_plan(flags: HookType, size: usize, translated_ok: bool) -> EmbedPlan {
    if !flags.intersects(HookType::EMBED_ABLE) {
        return EmbedPlan {
            wait: false,
            keep_embed_able: true,
        };
    }
    if !embed_length_gate(flags, size) {
        EmbedPlan {
            wait: false,
            keep_embed_able: false,
        }
    } else if translated_ok {
        EmbedPlan {
            wait: true,
            keep_embed_able: false,
        }
    } else {
        EmbedPlan {
            wait: true,
            keep_embed_able: true,
        }
    }
}

pub fn has_embed_write_back(
    flags: HookType,
    is_direct_read: bool,
    has_embed_fun: bool,
    padding: u64,
) -> bool {
    if is_direct_read
        || flags.contains(HookType::USING_CHAR)
        || !flags.contains(HookType::USING_STRING)
    {
        return false;
    }
    if has_embed_fun {
        return true;
    }
    if flags.contains(HookType::EMBED_AFTER_NEW) {
        return padding == 0;
    }
    flags.contains(HookType::EMBED_AFTER_OVERWRITE)
}

pub fn clear_text_filler(flags: HookType, host_codepage: u32) -> Vec<u8> {
    if !flags.intersects(HookType::CODEC_UTF8 | HookType::CODEC_UTF16 | HookType::CODEC_UTF32)
        && host_codepage == 932
    {
        vec![b' ', 0x81, 0x40]
    } else {
        vec![b' ']
    }
}

pub fn embed_after_new_size(size_origin: usize, buff_size: usize, zeros: usize) -> usize {
    size_origin.max(buff_size + zeros)
}

pub fn embed_after_new(translated: &[u8], size_origin: usize, zeros: usize) -> Vec<u8> {
    let size = embed_after_new_size(size_origin, translated.len(), zeros);
    let mut out = vec![0u8; size];
    out[..translated.len()].copy_from_slice(translated);
    out
}

#[allow(clippy::manual_assert)]
pub fn embed_after_overwrite(dst: &mut [u8], translated: &[u8], zeros: usize) {
    assert!(zeros <= dst.len(), "zeros past the buffer end");
    dst.fill(0);
    let copy = translated.len().min(dst.len());
    dst[..copy].copy_from_slice(&translated[..copy]);
    let terminator_start = dst.len() - zeros;
    dst[terminator_start..].fill(0);
}

fn append_return_name(name: &mut [u8; 60]) {
    let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    if len + b"_Return".len() < name.len() {
        name[len..len + 7].copy_from_slice(b"_Return");
        name[len + 7] = 0;
    } else {
        name.fill(0);
    }
}

pub fn hook_return(p: &RawHookParam, retaddr: usize) -> (RawHookParam, RawHookParam) {
    let mut next = *p;
    let flags = HookType::from_bits_truncate(next.hook_type);
    next.hook_type = (flags & !HookType::HOOK_RETURN).bits();
    next.address = retaddr as u64;
    next.emu_addr = 0;
    next.hook_type &= !(HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET).bits();
    next.function.fill(0);
    next.module.fill(0);
    append_return_name(&mut next.name);
    let mut old = next;
    old.hook_type |= HookType::HOOK_EMPTY.bits();
    (next, old)
}

pub fn notify_event_name(pid: u32, origin: &[u16]) -> String {
    let mut bytes = Vec::with_capacity(origin.len() * 2);
    for unit in origin {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let _ = crate::protocol::LUNA_EMBED_NOTIFY_EVENT_FMT;
    format!("LUNA_NOTIFY.{pid}.{}", djb2_n2(&bytes, DJB2_HASH0))
}

#[derive(Default)]
pub struct TranslateCache {
    entries: std::collections::HashMap<u64, Vec<u16>>,
}

impl TranslateCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn find(&self, hash: u64) -> Option<&[u16]> {
        self.entries.get(&hash).map(|v| v.as_slice())
    }

    pub fn insert(&mut self, hash: u64, translation: Vec<u16>) {
        self.entries.insert(hash, translation);
    }

    pub fn contains(&self, hash: u64) -> bool {
        self.entries.contains_key(&hash)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub fn check_translated_ok(buff: &[u8], cache: &TranslateCache) -> bool {
    if buff.len() > 1000 {
        return true;
    }
    cache.contains(texthash(buff))
}

pub trait TranslateCacheAccess {
    fn lookup(&mut self, hash: u64) -> Option<Vec<u16>>;

    fn store(&mut self, hash: u64, translation: Vec<u16>);
}

impl TranslateCacheAccess for TranslateCache {
    fn lookup(&mut self, hash: u64) -> Option<Vec<u16>> {
        self.find(hash).map(|v| v.to_vec())
    }

    fn store(&mut self, hash: u64, translation: Vec<u16>) {
        self.insert(hash, translation);
    }
}

pub fn wait_for_event<C>(
    mut time_ms: u32,
    event_name: &str,
    ctx: &mut C,
    mut embed_able_now: impl FnMut(&mut C) -> bool,
    mut wait_once: impl FnMut(&mut C, &str, u32) -> bool,
) -> bool {
    while time_ms != 0 {
        if !embed_able_now(ctx) {
            return false;
        }
        let sleep_step = time_ms.min(100);
        if wait_once(ctx, event_name, sleep_step) {
            return true;
        }
        time_ms -= sleep_step;
    }
    false
}

pub trait FontAttachHost {
    fn set_disable_font_switch(&mut self);

    fn attach_function(&mut self, flags: HookFontType);

    fn set_disable_mbwc(&mut self);

    fn set_disable_wcmb(&mut self);

    fn take_patch_fun(&mut self) -> Option<fn()>;

    fn set_dont_detach(&mut self);

    fn patch_fun_ptrs_patch_once(&mut self);
}

pub fn solve_font(host: &mut dyn FontAttachHost, embed_hook_font: HookFontType) {
    if embed_hook_font.intersects(HookFontType::DISABLE_FONT_SWITCH) {
        host.set_disable_font_switch();
    }
    if !embed_hook_font.is_empty() {
        host.attach_function(embed_hook_font);
    }
    if embed_hook_font.intersects(HookFontType::F_MULTIBYTE_TO_WIDE_CHAR) {
        host.set_disable_mbwc();
    }
    if embed_hook_font.intersects(HookFontType::F_WIDE_CHAR_TO_MULTIBYTE) {
        host.set_disable_wcmb();
    }
    if let Some(current_patch_fun) = host.take_patch_fun() {
        current_patch_fun();
        host.set_dont_detach();
    }
    host.patch_fun_ptrs_patch_once();
}

#[derive(Clone, Copy, Debug)]
pub struct EmbedSharedState<'a> {
    pub codepage: u32,

    pub clear_text: bool,

    pub text: &'a [u16],

    pub wait_time: u32,

    pub display_mode: DisplayMode,

    pub fast_skip_ignore: bool,

    pub host_connected: bool,
}

pub trait EmbedHost {
    fn shared_state(&self) -> EmbedSharedState<'_>;

    fn control_pressed(&self) -> bool;

    fn shift_pressed(&self) -> bool;

    fn return_pressed(&self) -> bool;

    fn wait_event(&mut self, event_name: &str, timeout_ms: u32) -> bool;

    fn thread_selected(&self, tp: ThreadParam) -> bool;

    fn solve_font(&mut self, embed_hook_font: HookFontType);

    fn line_separator(&self) -> &[u16];

    fn hook_flags(&self) -> HookType;

    fn hp_codepage(&self) -> u32;

    fn hp_is_ascii(&self) -> bool;

    fn embed_hook_font(&self) -> HookFontType;

    fn detected_codepage(&self) -> u32;

    fn process_id(&self) -> u32;

    fn with_codec(
        &mut self,
        f: &mut dyn FnMut(&mut DynamicShiftJisCodec, &dyn CodepageConverter) -> FilterBuffer,
    ) -> FilterBuffer;

    fn converter(&self) -> &dyn CodepageConverter;
}

#[derive(Debug)]
pub enum WaitForNotifyOutcome {
    ClearText,

    PassThrough,

    Translated(Vec<u8>),
}

fn source_codepage(host: &dyn EmbedHost, buff: &[u8]) -> Option<u32> {
    let shared_codepage = host.shared_state().codepage;
    let codepage = if host.hp_codepage() != 0 {
        host.hp_codepage()
    } else if shared_codepage != 0 {
        shared_codepage
    } else {
        host.detected_codepage()
    };
    if !host.hp_is_ascii() || codepage != 0 {
        return Some(codepage);
    }
    buff.is_ascii().then_some(crate::protocol::CP_UTF8)
}

fn source_text(host: &dyn EmbedHost, buff: &[u8], codepage: u32) -> Option<Vec<u16>> {
    crate::stringutils::commonparse_string(
        buff,
        host.hook_flags(),
        host.hp_codepage(),
        codepage,
        host.converter(),
    )
}

pub fn notify_event_name_for(host: &dyn EmbedHost, buff: &[u8]) -> Option<String> {
    let codepage = source_codepage(host, buff)?;
    let origin = source_text(host, buff, codepage)?;
    Some(notify_event_name(host.process_id(), &origin))
}

pub fn wait_for_notify(
    mut host: &mut dyn EmbedHost,
    tp: ThreadParam,
    buff: &[u8],
    cache: &mut dyn TranslateCacheAccess,
) -> WaitForNotifyOutcome {
    let state = host.shared_state();

    if state.display_mode == DisplayMode::Ori {
        let font_mask = host.embed_hook_font();
        host.solve_font(font_mask);
        return WaitForNotifyOutcome::PassThrough;
    }

    let Some(host_codepage) = source_codepage(host, buff) else {
        return WaitForNotifyOutcome::PassThrough;
    };
    if state.clear_text {
        return WaitForNotifyOutcome::ClearText;
    }
    let Some(origin) = source_text(host, buff, host_codepage) else {
        return WaitForNotifyOutcome::PassThrough;
    };
    let hash = texthash(buff);

    let translate: Vec<u16> = match cache.lookup(hash) {
        Some(found) => found,
        None => {
            let event_name = notify_event_name(host.process_id(), &origin);
            if !wait_for_event(
                state.wait_time,
                &event_name,
                &mut host,
                |host| {
                    let s = host.shared_state();
                    embed_able(
                        s.host_connected,
                        host.thread_selected(tp),
                        pause_key_held(
                            host.control_pressed(),
                            host.shift_pressed(),
                            host.return_pressed(),
                        ),
                        s.fast_skip_ignore,
                    )
                },
                |host, name, ms| host.wait_event(name, ms),
            ) {
                return WaitForNotifyOutcome::PassThrough;
            }
            let state = host.shared_state();
            let translate = state.text.to_vec();
            if translate.is_empty() {
                return WaitForNotifyOutcome::PassThrough;
            }
            cache.store(hash, translate.clone());
            translate
        }
    };

    let mut translate = translate;
    let separator = host.line_separator().to_vec();
    if !separator.is_empty() {
        translate = crate::stringutils::str_replace_utf16(&translate, &[b'\n' as u16], &separator);
    }

    let state = host.shared_state();

    let effective_cp = if host.hp_codepage() != 0 {
        host.hp_codepage()
    } else {
        host_codepage
    };
    translate = adjust_spaces(
        &translate,
        host.hook_flags(),
        effective_cp,
        host.converter(),
    );

    translate = apply_display_mode(translate, &origin, state.display_mode);

    let font_mask = host.embed_hook_font();
    let flags = host.hook_flags();
    let hp_cp = host.hp_codepage();
    host.solve_font(font_mask);
    let converted = host.with_codec(&mut |codec, convert| {
        cast_back(
            flags,
            hp_cp,
            host_codepage,
            false,
            &translate,
            Some(codec),
            convert,
        )
    });
    WaitForNotifyOutcome::Translated(converted.into_bytes())
}

#[cfg(test)]
#[path = "../tests/unit/embed.rs"]
mod tests;
