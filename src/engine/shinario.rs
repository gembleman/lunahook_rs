use super::check::{CheckBy, check};
use super::config::{
    EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, char_filter_bytes, string_filter_bytes};
use crate::install::{
    DynamicHookContext, DynamicInstallReport, TriggerOutcome, TriggerRearmPolicy, arm_trigger,
    disarm_trigger,
};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const FILE_EVIDENCE: &[&str] = &["RIO.INI", "*.war"];

pub const GDI_MODULE: &str = "gdi32.dll";
pub const EXTTEXT_SYMBOL: &str = "GetTextExtentPoint32A";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

pub const DEFAULT_VERSION: u32 = 0;

const MIN_SCENARIO_VERSION: u32 = 21;
const MODERN_LAYOUT_VERSION: u32 = 48;
const SHINARIO_TRIGGER_VERSION: u32 = 50;
const OLD_LAYOUT_VERSION: u32 = 40;
const MODERN_TEXT_OFFSET: i32 = 0x160;
const OLD_TEXT_OFFSET: i32 = 0x54;
const MODERN_SCRIPT_CURSOR: usize = 0x168;
const MODERN_LINE_ORIGIN: usize = 0x16c;
const MODERN_GLYPH_ADVANCE: usize = 0x170;

const RUBY_TAG_PREFIX: &[u8] = b"_t!";
const SHINARIO_BOUTEN: &[u8] = b"\x81\x45";

const SHINARIO_LINE_SEPARATOR: &[u16] = &[b'_' as u16, b'r' as u16];
const SHINARIO_TAIL: &[u8] = b" \x81\x40 ";
const SHINARIO_FONT: &[u8] = b"\x82\x6c\x82\x72 \x83\x53\x83\x56\x83\x62\x83\x4e";
const MAX_SHINARIO_STACK_SLOTS: usize = 100;
const MAX_SHINARIO_DYNAMIC_CANDIDATES: usize = 100;
const SHINARIO_RENDER_KEY_LIMIT: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ShinarioRenderKey {
    script: u32,
    x: u32,
    y: u32,
    glyph: u16,
    glyph_len: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ShinarioRender {
    engine: usize,
    key: ShinarioRenderKey,
}

#[derive(Debug, Default)]
struct ShinarioRenderKeys {
    engine: Option<usize>,
    seen: HashSet<ShinarioRenderKey>,
}

impl ShinarioRenderKeys {
    fn accept(&mut self, render: ShinarioRender) -> bool {
        if self.engine != Some(render.engine) || self.seen.len() >= SHINARIO_RENDER_KEY_LIMIT {
            self.engine = Some(render.engine);
            self.seen.clear();
        }
        self.seen.insert(render.key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ShinarioScript {
    base: usize,
    end: usize,
}

#[derive(Default)]
struct ShinarioFilterState {
    generation: u64,
    last_by_stream: HashMap<ShinarioStreamKey, Vec<u8>>,
    modern_render_keys: ShinarioRenderKeys,
    scripts: HashMap<usize, ShinarioScript>,
    active_engine: Option<usize>,
    ruby: Vec<Vec<u8>>,
    ruby_source: Option<usize>,
}

type ShinarioStreamKey = (usize, usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShinarioModern {
    Message,
    Glyph(Option<ShinarioRender>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ShinarioCallContext {
    generation: u64,
    hook_address: usize,
    call_site: usize,
    source_base: usize,
    modern: Option<ShinarioModern>,
}

impl ShinarioFilterState {
    fn sync(&mut self, generation: u64) {
        if self.generation == generation {
            return;
        }
        self.generation = generation;
        self.last_by_stream.clear();
        self.modern_render_keys = ShinarioRenderKeys::default();
        self.scripts.clear();
        self.active_engine = None;
        self.ruby.clear();
        self.ruby_source = None;
    }

    fn modern_message(&mut self, engine: usize, glyph: &[u8]) -> Option<Vec<u8>> {
        let cursor = crate::engine::safe_read::u32(engine.checked_add(MODERN_SCRIPT_CURSOR)?)?;
        let start = usize::try_from(cursor).ok()?.checked_sub(glyph.len())?;
        if crate::engine::safe_read::bytes(start, glyph.len())?.as_slice() != glyph {
            return None;
        }

        let base = match self.scripts.get(&engine) {
            Some(script) if (script.base..script.end).contains(&start) => script.base,
            _ => start,
        };
        let bytes = crate::engine::safe_read::c_string(base, crate::protocol::TEXT_BUFFER_SIZE);
        if bytes.is_empty() {
            return None;
        }
        self.scripts.insert(
            engine,
            ShinarioScript {
                base,
                end: base.saturating_add(bytes.len()),
            },
        );
        Some(bytes)
    }

    fn accept_message(&mut self, engine: usize, stream: ShinarioStreamKey, text: &[u8]) -> bool {
        if self.active_engine != Some(engine) {
            self.active_engine = Some(engine);
            self.last_by_stream.remove(&stream);
        }
        if self.ruby_source.is_some_and(|source| source != engine) && self.is_previous_ruby(text) {
            return false;
        }
        if self
            .last_by_stream
            .get(&stream)
            .is_some_and(|last| last == text)
        {
            return false;
        }

        self.last_by_stream.insert(stream, text.to_vec());
        let ruby = shinario_ruby_texts(text);
        if !ruby.is_empty() {
            self.ruby_source = Some(engine);
        }
        self.ruby = ruby;
        true
    }

    fn is_previous_ruby(&self, text: &[u8]) -> bool {
        if text.is_empty() {
            return false;
        }
        let joined = self.ruby.concat();
        joined.len() >= text.len() && joined.windows(text.len()).any(|part| part == text)
    }
}

fn shinario_ruby_tag(params: &[u8]) -> Option<(&[u8], usize)> {
    let comma = params.iter().rposition(|&byte| byte == b',')?;
    let ruby = &params[comma + 1..];
    if ruby.is_empty() {
        return None;
    }
    let head = &params[..comma];
    let count = head
        .iter()
        .rposition(|&byte| byte == b',')
        .map_or(head, |split| &head[split + 1..]);
    let count = std::str::from_utf8(count).ok()?.parse::<usize>().ok()?;
    (count != 0).then_some((ruby, count))
}

fn sjis_prefix(text: &[u8], chars: usize) -> &[u8] {
    let mut offset = 0;
    for _ in 0..chars {
        let Some(&lead) = text.get(offset) else {
            break;
        };
        offset += if is_sjis_lead(lead) && offset + 1 < text.len() {
            2
        } else {
            1
        };
    }
    &text[..offset]
}

enum ShinarioTag<'a> {
    Ruby {
        ruby: &'a [u8],
        base: &'a [u8],
        rest: &'a [u8],
    },
    Plain {
        rest: &'a [u8],
    },
}

fn shinario_take_tag(text: &[u8]) -> Option<ShinarioTag<'_>> {
    let after = text.strip_prefix(RUBY_TAG_PREFIX)?;
    let end = after
        .iter()
        .position(|&byte| byte == b'/' || byte == b'>')?;
    let rest = &after[end + 1..];
    if after[end] != b'/' {
        return Some(ShinarioTag::Plain { rest });
    }
    let Some((ruby, base_chars)) = shinario_ruby_tag(&after[..end]) else {
        return Some(ShinarioTag::Plain { rest });
    };
    let base = sjis_prefix(rest, base_chars);
    Some(ShinarioTag::Ruby {
        ruby,
        base,
        rest: &rest[base.len()..],
    })
}

fn shinario_join_tags(text: &[u8]) -> (Vec<u8>, Vec<u8>, &[u8]) {
    let mut bases = Vec::new();
    let mut rubies = Vec::new();
    let mut rest = text;
    loop {
        match shinario_take_tag(rest) {
            Some(ShinarioTag::Ruby {
                ruby,
                base,
                rest: next,
            }) => {
                bases.extend_from_slice(base);
                rubies.extend_from_slice(ruby);
                rest = next;
            }
            Some(ShinarioTag::Plain { rest: next }) => {
                rest = next;
                break;
            }
            None => break,
        }
    }
    (bases, rubies, rest)
}

fn shinario_is_bouten(ruby: &[u8]) -> bool {
    !ruby.is_empty() && ruby.chunks(2).all(|chunk| chunk == SHINARIO_BOUTEN)
}

fn shinario_expand_ruby(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(tag) = rest
        .windows(RUBY_TAG_PREFIX.len())
        .position(|window| window == RUBY_TAG_PREFIX)
    {
        out.extend_from_slice(&rest[..tag]);
        let markup = &rest[tag..];
        let (base, ruby, next) = shinario_join_tags(markup);
        if next.len() == markup.len() {
            out.extend_from_slice(&markup[..RUBY_TAG_PREFIX.len()]);
            rest = &markup[RUBY_TAG_PREFIX.len()..];
            continue;
        }
        if !ruby.is_empty() {
            out.extend_from_slice(&base);
            if !shinario_is_bouten(&ruby) {
                out.push(b'(');
                out.extend_from_slice(&ruby);
                out.push(b')');
            }
        }
        rest = next;
    }
    out.extend_from_slice(rest);
    out
}

fn shinario_ruby_texts(text: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(tag) = rest
        .windows(RUBY_TAG_PREFIX.len())
        .position(|window| window == RUBY_TAG_PREFIX)
    {
        let markup = &rest[tag..];
        let (_, ruby, next) = shinario_join_tags(markup);
        if next.len() == markup.len() {
            rest = &markup[RUBY_TAG_PREFIX.len()..];
            continue;
        }
        if !ruby.is_empty() {
            found.push(ruby);
        }
        rest = next;
    }
    found
}

thread_local! {
    static SHINARIO_STATE: RefCell<ShinarioFilterState> =
        RefCell::new(ShinarioFilterState::default());
    static SHINARIO_CALL: RefCell<Option<ShinarioCallContext>> =
        const { RefCell::new(None) };
}

#[cfg(not(test))]
static SHINARIO_FILTER_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[cfg(not(test))]
fn filter_generation() -> u64 {
    SHINARIO_FILTER_GENERATION.load(Ordering::Acquire)
}

#[cfg(not(test))]
fn advance_filter_generation() {
    SHINARIO_FILTER_GENERATION.fetch_add(1, Ordering::AcqRel);
}

#[cfg(test)]
thread_local! {
    static SHINARIO_FILTER_GENERATION: std::cell::Cell<u64> = const { std::cell::Cell::new(1) };
}

#[cfg(test)]
fn filter_generation() -> u64 {
    SHINARIO_FILTER_GENERATION.get()
}

#[cfg(test)]
fn advance_filter_generation() {
    SHINARIO_FILTER_GENERATION.set(SHINARIO_FILTER_GENERATION.get() + 1);
}

static SHINARIO_MODERN_CALL_SITE: AtomicUsize = AtomicUsize::new(0);

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

pub fn parse_version(bytes: &[u8]) -> Option<u32> {
    let marker = bytes.windows(3).position(|window| window == b"v2.")?;
    let mut value = 0u32;
    let mut digits = 0usize;
    for &byte in bytes.get(marker + 3..)? {
        if !byte.is_ascii_digit() {
            break;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
        digits += 1;
    }
    (digits != 0).then_some(value)
}

fn read_ini_version(path: &std::path::Path) -> Result<Option<u32>, std::io::Error> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::with_capacity(0x40);
    file.take(0x40).read_to_end(&mut bytes)?;
    Ok(parse_ini_version(&bytes))
}

fn parse_ini_version(bytes: &[u8]) -> Option<u32> {
    let bounded = &bytes[..bytes.len().min(0x40)];
    let end = bounded
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bounded.len());
    parse_version(&bounded[..end])
}

fn process_ini_name(process_name: &str) -> Option<String> {
    let basename = process_name.rsplit(['\\', '/']).next()?;
    let (stem, _) = basename.rsplit_once('.')?;
    (!stem.is_empty()).then(|| format!("{stem}.ini"))
}

fn runtime_version_in(cwd: &std::path::Path, process_name: Option<&str>) -> u32 {
    let rio_ini = cwd.join("RIO.INI");
    if let Ok(version) = read_ini_version(&rio_ini) {
        return version.unwrap_or(0);
    }

    let Some(fallback) = process_name.and_then(process_ini_name) else {
        return 0;
    };
    read_ini_version(&cwd.join(fallback))
        .ok()
        .flatten()
        .unwrap_or(0)
}

pub fn runtime_version(process_name: Option<&str>) -> u32 {
    runtime_version_in(std::path::Path::new("."), process_name)
}

pub fn wants_legacy_gdi_pc_hook(version: u32) -> bool {
    version < MIN_SCENARIO_VERSION
}

pub fn wants_trigger_pc_hooks(version: u32) -> bool {
    version >= SHINARIO_TRIGGER_VERSION
}

pub fn reset_shinario_filter_state() {
    advance_filter_generation();
}

pub fn shinario_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    if buffer.as_bytes().ends_with(SHINARIO_TAIL) {
        buffer.clear();
        return;
    }

    if buffer.as_bytes() == SHINARIO_FONT {
        buffer.clear();
        return;
    }

    let generation = filter_generation();
    let decision = SHINARIO_STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.sync(generation);

        let call = SHINARIO_CALL.with(|call| call.borrow_mut().take());
        let call =
            call.filter(|call| call.generation == generation && call.hook_address == hp.address);

        if let Some(call) = call.as_ref()
            && let Some(modern) = call.modern
        {
            let expected = SHINARIO_MODERN_CALL_SITE.load(Ordering::Acquire);
            if expected != 0 && call.call_site != expected {
                trace_render_decision(None, "drop=call-site");
                return false;
            }
            let ShinarioModern::Glyph(render) = modern else {
                let stream = (call.hook_address, call.source_base);
                let accepted = state.accept_message(call.source_base, stream, buffer.as_bytes());
                trace_message_decision(call.source_base, buffer.as_bytes(), accepted);
                return accepted;
            };
            let Some(render) = render else {
                trace_render_decision(None, "drop=no-key");
                return false;
            };
            let accepted = state.modern_render_keys.accept(render);
            trace_render_decision(Some(render), if accepted { "ok" } else { "drop=repeat" });
            return accepted;
        }

        let stream_key = call.as_ref().map_or((hp.address, 0), |call| {
            (call.hook_address, call.source_base)
        });

        let duplicate = state
            .last_by_stream
            .get(&stream_key)
            .is_some_and(|last| last == buffer.as_bytes());
        if !duplicate {
            state
                .last_by_stream
                .insert(stream_key, buffer.as_bytes().to_vec());
        }
        !duplicate
    });
    if !decision {
        buffer.clear();
        return;
    }

    char_filter_bytes(buffer, b'\n');
    string_filter_bytes(buffer, b"_r");
    let expanded = shinario_expand_ruby(buffer.as_bytes());
    buffer.assign_vec(expanded);
}

pub fn shinario_read_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"_r");
    let expanded = shinario_expand_ruby(buffer.as_bytes());
    buffer.assign_vec(expanded);
}

impl HookConfig {
    pub fn shinario_legacy_gdi() -> Self {
        Self {
            architecture: Architecture::X86,
            name: EXTTEXT_SYMBOL,
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(16 * 1024),
                indirect: Indirection::Direct,
                length_offset: std::num::NonZeroI16::new(3),
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn shinario_scenario(version: u32) -> Self {
        let (source, offset) = if version >= MODERN_LAYOUT_VERSION {
            (Register::Esi, MODERN_TEXT_OFFSET)
        } else if version >= OLD_LAYOUT_VERSION {
            (Register::Ebp, MODERN_TEXT_OFFSET)
        } else {
            (Register::Ebp, OLD_TEXT_OFFSET)
        };

        Self {
            architecture: Architecture::X86,
            name: "EmbedShinario",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(source),
                encoding: SourceEncoding::Ansi { codepage: 932 },
                read: TextReadOptions::null_terminated(16 * 1024),
                indirect: Indirection::Indirect { index: offset },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(shinario_filter),
            text_fun: Some(shinario_scenario_text_fun),
            line_separator: SHINARIO_LINE_SEPARATOR,
        }
    }

    pub fn shinario_trigger() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ShinaRio trigger",
            hook_type: HookType::HOOK_EMPTY,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                SourceEncoding::Ansi { codepage: 932 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn shinario_read() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ShinaRio READ",
            hook_type: HookType::USING_STRING | HookType::DIRECT_READ,
            extraction: ExtractionSpec {
                source: ExtractionSource::DirectRead,
                encoding: SourceEncoding::Ansi { codepage: 932 },
                read: TextReadOptions::null_terminated(16 * 1024),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(shinario_read_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

fn stack_word(context: &HookContext, index: usize) -> Option<usize> {
    let stack = context.stack as usize;
    let address = stack.checked_add(index.checked_mul(std::mem::size_of::<usize>())?)?;
    crate::engine::safe_read::usize(address)
}

fn scenario_register(context: &HookContext, offset: i32) -> Option<usize> {
    #[cfg(target_arch = "x86")]
    {
        if offset == Register::Esi.reg_offset() {
            return Some(context.esi);
        }
        if offset == Register::Ebp.reg_offset() {
            return Some(context.ebp);
        }
    }
    #[cfg(not(target_arch = "x86"))]
    let _ = (context, offset);
    None
}

fn backtrack_text(address: usize) -> Option<usize> {
    let mut cursor = address;
    for _ in 0..1500 {
        cursor = cursor.checked_sub(1)?;
        if crate::engine::safe_read::u8(cursor)? == 0 {
            return cursor.checked_add(1);
        }
    }
    None
}

fn record_scenario_call(
    context: &HookContext,
    hp: &HookParam,
    source_base: usize,
    modern: Option<ShinarioModern>,
    split: &mut Option<usize>,
) {
    let return_address = stack_word(context, 0).unwrap_or(0);
    if return_address == 0 {
        SHINARIO_CALL.with(|call| *call.borrow_mut() = None);
        return;
    }

    *split = Some(return_address);
    SHINARIO_CALL.with(|call| {
        *call.borrow_mut() = Some(ShinarioCallContext {
            generation: filter_generation(),
            hook_address: hp.address,
            call_site: return_address,
            source_base,
            modern,
        });
    });
}

fn scenario_text_pointer(context: &HookContext, hp: &HookParam) -> Option<usize> {
    scenario_register(context, hp.offset)
        .and_then(|base| {
            let offset = usize::try_from(hp.index).ok()?;
            let pointer = crate::engine::safe_read::usize(base.checked_add(offset)?)?;
            (pointer != 0).then_some(pointer)
        })
        .or_else(|| stack_word(context, 2).filter(|&pointer| pointer != 0))
}

fn current_gdi_text(context: &HookContext) -> Option<Vec<u8>> {
    let pointer = stack_word(context, 2).filter(|&pointer| pointer != 0)?;
    let length = stack_word(context, 3)?;
    if length == 0 || length > crate::protocol::TEXT_BUFFER_SIZE {
        return None;
    }
    crate::engine::safe_read::bytes(pointer, length)
}

fn modern_render(engine: usize, glyph: &[u8]) -> Option<ShinarioRender> {
    if engine < 0x10000 || glyph.is_empty() || glyph.len() > 2 {
        return None;
    }
    let glyph_value = u16::from(glyph[0]) | (u16::from(*glyph.get(1).unwrap_or(&0)) << 8);
    let read = |offset| crate::engine::safe_read::u32(engine.checked_add(offset)?);
    Some(ShinarioRender {
        engine,
        key: ShinarioRenderKey {
            script: read(MODERN_SCRIPT_CURSOR)?,
            x: read(MODERN_LINE_ORIGIN)?,
            y: read(MODERN_GLYPH_ADVANCE)?,
            glyph: glyph_value,
            glyph_len: glyph.len() as u8,
        },
    })
}

#[cfg(feature = "shinario-trace")]
fn trace_gdi_call(context: &HookContext, bytes: Option<&[u8]>) {
    use std::fmt::Write;
    let mut line = String::with_capacity(64);
    let _ = write!(
        line,
        "SR gdi ret={:x} ptr={:x} len={:x} b=",
        stack_word(context, 0).unwrap_or(0),
        stack_word(context, 2).unwrap_or(0),
        stack_word(context, 3).unwrap_or(0)
    );
    for byte in bytes.unwrap_or(&[]).iter().take(8) {
        let _ = write!(line, "{byte:02x}");
    }
    crate::host::log_console(line.as_bytes());
}

#[cfg(not(feature = "shinario-trace"))]
fn trace_gdi_call(_context: &HookContext, _bytes: Option<&[u8]>) {}

#[cfg(feature = "shinario-trace")]
fn trace_render_decision(render: Option<ShinarioRender>, verdict: &str) {
    use std::fmt::Write;
    let mut line = String::with_capacity(72);
    match render {
        Some(render) => {
            let _ = write!(
                line,
                "SR key e={:x} s={:x} x={:x} y={:x} g={:04x}/{}",
                render.engine,
                render.key.script,
                render.key.x,
                render.key.y,
                render.key.glyph,
                render.key.glyph_len
            );
        }
        None => line.push_str("SR key none"),
    }
    let _ = write!(line, " {verdict}");
    crate::host::log_console(line.as_bytes());
}

#[cfg(not(feature = "shinario-trace"))]
fn trace_render_decision(_render: Option<ShinarioRender>, _verdict: &str) {}

#[cfg(feature = "shinario-trace")]
fn trace_message_decision(engine: usize, text: &[u8], accepted: bool) {
    let decoded = crate::install::decode_ansi(932, text).unwrap_or_default();
    let verdict = if accepted { "ok" } else { "drop" };
    crate::host::log_console(
        format!("SR msg e={engine:x} n={} {verdict} t={decoded}", text.len()).as_bytes(),
    );
}

#[cfg(not(feature = "shinario-trace"))]
fn trace_message_decision(_engine: usize, _text: &[u8], _accepted: bool) {}

fn shinario_scenario_text_fun(
    context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    SHINARIO_CALL.with(|call| *call.borrow_mut() = None);

    let source_base = scenario_register(context, hp.offset).unwrap_or(0);
    if hp.offset == Register::Esi.reg_offset() {
        let Some(glyph) = current_gdi_text(context) else {
            trace_gdi_call(context, None);
            return;
        };
        if glyph.is_empty() {
            trace_gdi_call(context, None);
            return;
        }
        trace_gdi_call(context, Some(&glyph));

        let generation = filter_generation();
        let message = SHINARIO_STATE.with(|state| {
            let mut state = state.borrow_mut();
            state.sync(generation);
            state.modern_message(source_base, &glyph)
        });
        let (modern, bytes) = match message {
            Some(text) => (ShinarioModern::Message, text),
            None => (
                ShinarioModern::Glyph(modern_render(source_base, &glyph)),
                glyph,
            ),
        };
        record_scenario_call(context, hp, source_base, Some(modern), split);
        buffer.assign_vec(bytes);
        return;
    }

    let Some(mut pointer) = scenario_text_pointer(context, hp) else {
        return;
    };

    if hp.offset == Register::Ebp.reg_offset() {
        let Some(start) = backtrack_text(pointer) else {
            return;
        };
        pointer = start;
    }

    let bytes = crate::engine::safe_read::c_string(pointer, crate::protocol::TEXT_BUFFER_SIZE);
    if !bytes.is_empty() {
        record_scenario_call(context, hp, source_base, None, split);
        buffer.assign_bytes(&bytes);
    }
}

const SHINARIO_NAME_CAPACITY: usize = 0x20;

static SHINARIO_DISPATCH2_DATA: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

fn shinario_next_text(address: usize) -> Option<usize> {
    let text = crate::engine::safe_read::c_string(address, crate::protocol::TEXT_BUFFER_SIZE);
    if text.is_empty() {
        return None;
    }
    let tail = address.checked_add(text.len())?;
    const ZERO_RUN: usize = 6;
    let window = crate::engine::safe_read::bytes(tail, ZERO_RUN + 1)?;
    let zero_run = window[1..ZERO_RUN].iter().all(|&byte| byte == 0);
    if zero_run && window[ZERO_RUN] != 0 {
        tail.checked_add(ZERO_RUN)
    } else {
        None
    }
}

fn shinario_is_text_list(address: usize) -> bool {
    shinario_next_text(address).is_some()
}

fn shinario_dispatch_text2(
    address: usize,
    padding_space: bool,
    new_data: &[u8],
) -> Option<(usize, Vec<u8>)> {
    let old_data = crate::engine::safe_read::c_string(address, crate::protocol::TEXT_BUFFER_SIZE);
    if old_data.is_empty() {
        return None;
    }

    let mut data_guard = SHINARIO_DISPATCH2_DATA.lock().unwrap();
    if old_data == *data_guard {
        return None;
    }
    if old_data.as_slice() == SHINARIO_FONT {
        return None;
    }

    let is_name = old_data.len() < SHINARIO_NAME_CAPACITY
        && crate::engine::safe_read::u8(address.checked_add(SHINARIO_NAME_CAPACITY - 1)?)
            == Some(0)
        && crate::engine::safe_read::u8(address.checked_add(SHINARIO_NAME_CAPACITY)?)
            .is_some_and(|byte| byte != 0);

    if new_data == old_data.as_slice() {
        return None;
    }

    let mut new_data = new_data.to_vec();
    if padding_space && !new_data.is_empty() && (new_data[0] as i8) > 0 {
        let mut padded = Vec::with_capacity(new_data.len() + 2);
        padded.extend_from_slice(b"  ");
        padded.extend_from_slice(&new_data);
        new_data = padded;
    }

    if is_name && new_data.len() >= SHINARIO_NAME_CAPACITY {
        *data_guard = new_data[..SHINARIO_NAME_CAPACITY - 1].to_vec();
        let mut bytes = new_data[..SHINARIO_NAME_CAPACITY].to_vec();
        bytes.push(0);
        Some((address, bytes))
    } else {
        if new_data.len() > old_data.len() {
            new_data.truncate(old_data.len());
        }
        *data_guard = new_data.clone();
        new_data.push(0);
        Some((address, new_data))
    }
}

pub(crate) fn shinario_scenario_embed_callback(
    config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let register = match config.extraction.source {
        ExtractionSource::Register(register @ (Register::Esi | Register::Ebp)) => register,
        _ => return None,
    };
    let Indirection::Indirect { index: text_offset } = config.extraction.indirect else {
        return None;
    };
    let text_offset = usize::try_from(text_offset).ok()?;
    let backtrack = register != Register::Esi;

    let argaddr = scenario_register(context, register.reg_offset())?;

    let field_address = argaddr.checked_add(text_offset)?;
    let text_address = crate::engine::safe_read::usize(field_address)?;
    let char_address = unsafe { context.read_stack_slot(2) }.unwrap_or(0);

    crate::engine::safe_read::u8(text_address)?;

    let mut text = text_address;
    if backtrack {
        text = backtrack_text(text)?;
    }
    if crate::engine::safe_read::u8(text)? == 0 {
        return None;
    }

    if shinario_is_text_list(text) {
        return None;
    }

    let mut new_data = translated.to_vec();
    new_data.extend_from_slice(SHINARIO_TAIL);

    let write = shinario_dispatch_text2(text, backtrack, &new_data);

    let mut ops = Vec::with_capacity(2);
    if let Some((address, bytes)) = &write {
        ops.push(EmbedOp::InPlace {
            address: *address,
            bytes: bytes.clone(),
        });
    }

    if backtrack && crate::engine::safe_read::u8(char_address).is_some() {
        let bytes_before_current = text_address.wrapping_sub(text);
        let byte_at = |offset: usize| -> Option<u8> {
            if let Some((_, bytes)) = &write
                && let Some(&byte) = bytes.get(offset)
            {
                return Some(byte);
            }
            crate::engine::safe_read::u8(text.checked_add(offset)?)
        };
        let char_bytes = if bytes_before_current == 2 {
            let m2 = byte_at(0)?;
            let m1 = byte_at(1)?;
            Some(if (m2 as i8) < 0 {
                vec![m2, m1]
            } else {
                vec![m1, 0]
            })
        } else if bytes_before_current == 1 {
            byte_at(0).map(|byte| vec![byte, 0])
        } else {
            None
        };
        if let Some(bytes) = char_bytes {
            ops.push(EmbedOp::InPlace {
                address: char_address,
                bytes,
            });
        }
    }

    if ops.is_empty() {
        None
    } else {
        Some(EmbedWrite { ops })
    }
}

fn is_sjis_lead(byte: u8) -> bool {
    (0x81..=0x9f).contains(&byte) || (0xe0..=0xef).contains(&byte)
}

fn is_sjis_trail(byte: u8) -> bool {
    (0x40..=0x7e).contains(&byte) || (0x80..=0xfc).contains(&byte)
}

fn is_sjis_text(bytes: &[u8]) -> bool {
    for index in 0..5 {
        let offset = index * 2;
        let Some(&lead) = bytes.get(offset) else {
            return false;
        };
        let Some(&trail) = bytes.get(offset + 1) else {
            return false;
        };
        if !is_sjis_lead(lead) || !is_sjis_trail(trail) {
            return false;
        }
    }
    true
}

fn has_r_separator(bytes: &[u8]) -> bool {
    bytes.windows(2).any(|window| window == b"_r")
}

#[derive(Clone)]
struct ShinarioTriggerState {
    completed: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    addresses: Arc<[usize]>,
}

impl ShinarioTriggerState {
    fn complete(&self, report: &DynamicInstallReport) {
        if report.installed == 0 && report.duplicate == 0 {
            return;
        }
        if self.completed.swap(true, Ordering::AcqRel) {
            return;
        }
        for &address in &self.addresses[..] {
            disarm_trigger(address);
        }
    }
}

fn scan_shinario_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    let mut found = false;
    let mut addresses = Vec::new();
    for index in 0..MAX_SHINARIO_STACK_SLOTS {
        let Some(address) = stack_word(context.hook(), index) else {
            continue;
        };
        if address == 0 || addresses.contains(&address) {
            continue;
        }
        let text = crate::engine::safe_read::c_string(address, 16 * 1024);
        if text.len() <= 9 || (!is_sjis_text(&text) && !has_r_separator(&text)) {
            continue;
        }
        addresses.push(address);
        context.install(HookCandidate {
            address,
            config: HookConfig::shinario_read(),
        });
        found = true;
        if addresses.len() >= MAX_SHINARIO_DYNAMIC_CANDIDATES {
            break;
        }
    }
    if found {
        TriggerOutcome::Matched
    } else {
        TriggerOutcome::Miss
    }
}

fn shinario_trigger(
    context: &mut DynamicHookContext<'_>,
    state: &ShinarioTriggerState,
) -> TriggerOutcome {
    if state.completed.load(Ordering::Acquire) {
        context.prevent_rearm();
        return TriggerOutcome::Matched;
    }
    if state.running.swap(true, Ordering::AcqRel) {
        return TriggerOutcome::Miss;
    }
    context.on_install_success({
        let state = state.clone();
        move |report| state.complete(report)
    });
    let outcome = scan_shinario_trigger(context);
    state.running.store(false, Ordering::Release);
    outcome
}

pub fn arm_runtime_triggers(ext_text: Option<usize>, glyph: Option<usize>, version: u32) {
    let mut addresses = Vec::with_capacity(2);
    for address in [glyph, ext_text].into_iter().flatten() {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if version < SHINARIO_TRIGGER_VERSION {
        for &address in &addresses {
            disarm_trigger(address);
        }
        return;
    }

    let state = ShinarioTriggerState {
        completed: Arc::new(AtomicBool::new(false)),
        running: Arc::new(AtomicBool::new(false)),
        addresses: Arc::from(addresses.clone()),
    };
    for address in addresses {
        disarm_trigger(address);
        let state = state.clone();
        arm_trigger(
            address,
            TriggerRearmPolicy::OnMissOrInstallFailure,
            move |context| shinario_trigger(context, &state),
        );
    }
}

pub fn disarm_runtime_trigger(address: usize) {
    disarm_trigger(address);
}

fn find_modern_gdi_return(input: &dyn ScanInput) -> Option<usize> {
    const SIGNATURE: &str =
        "8b 44 24 40 8b 4c 24 44 8d 54 24 14 52 50 8d 86 18 06 00 00 50 51 ff 15 ?? ?? ?? ??";
    let pattern = BytePattern::parse(SIGNATURE).ok()?;
    for range in input.ranges().iter().filter(|range| range.executable) {
        let Some(offset) = pattern.find(&range.bytes) else {
            continue;
        };
        return range.base.checked_add(offset)?.checked_add(pattern.len());
    }
    None
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ShinarioAdapter;

impl ShinarioAdapter {
    pub const fn name(self) -> &'static str {
        "ShinaRio"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(FILE_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_exports(input, None, None)
    }

    pub fn discover_with_exports(
        self,
        input: &dyn ScanInput,
        ext_text: Option<usize>,
        glyph: Option<usize>,
    ) -> DiscoveryResult {
        self.discover_with_exports_and_version(
            input,
            ext_text,
            glyph,
            runtime_version(input.process_name()),
        )
    }

    pub fn discover_with_exports_and_version(
        self,
        input: &dyn ScanInput,
        ext_text: Option<usize>,
        glyph: Option<usize>,
        version: u32,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let modern_call_site = (version >= MODERN_LAYOUT_VERSION)
            .then(|| find_modern_gdi_return(input))
            .flatten()
            .unwrap_or(0);
        SHINARIO_MODERN_CALL_SITE.store(modern_call_site, Ordering::Release);

        if version < MIN_SCENARIO_VERSION {
            return ext_text
                .map(|address| {
                    DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::shinario_legacy_gdi(),
                    }])
                })
                .unwrap_or(DiscoveryResult::NoMatch);
        }

        let mut candidates = Vec::new();
        if let Some(address) = ext_text {
            candidates.push(HookCandidate {
                address,
                config: HookConfig::shinario_scenario(version),
            });
        }
        if version >= SHINARIO_TRIGGER_VERSION
            && let Some(address) = glyph
            && Some(address) != ext_text
        {
            candidates.push(HookCandidate {
                address,
                config: HookConfig::shinario_trigger(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(ShinarioAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/shinario.rs"]
mod tests;
