use super::*;

pub struct PipeTextSink {
    io: crate::host::IoSlot,
    wire: WireStateView,
    process_id: u32,
}

impl PipeTextSink {
    pub fn new(
        io: crate::host::IoSlot,
        wire: Arc<RwLock<HashMap<usize, WireHookState>>>,
        process_id: u32,
    ) -> Self {
        Self::with_wire_view(io, WireStateView(wire), process_id)
    }

    pub(super) fn with_wire_view(
        io: crate::host::IoSlot,
        wire: WireStateView,
        process_id: u32,
    ) -> Self {
        Self {
            io,
            wire,
            process_id,
        }
    }
}

thread_local! {
    static SERIALIZE_SCRATCH: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };

    static EMBED_RESPONSE: std::cell::RefCell<Option<(usize, Vec<u8>)>> =
        const { std::cell::RefCell::new(None) };
}

impl TextSink for PipeTextSink {
    fn send(&self, event: TextEvent) -> Result<(), TextSinkError> {
        EMBED_RESPONSE.with(|response| response.borrow_mut().take());
        let ctx = queryrelativeret(event.context.retn) as u64;
        let Some(state) = self.wire.get(event.hook.address) else {
            return Ok(());
        };
        let tp = ThreadParam {
            process_id: self.process_id,
            addr: event.hook.address as u64,

            ctx,
            ctx2: event.context.split.unwrap_or(0) as u64,
        };
        let payload = &event.raw_bytes;

        let flags = crate::embed::effective_embed_able_flags(
            HookType::from_bits_truncate(state.raw.hook_type),
            crate::embed::peek_embed_able_override(),
        );
        let mut kind = flags.bits();
        let mut round_trip = None;
        let raw = state.raw;
        if flags.contains(HookType::EMBED_ABLE) {
            let has_write_back = crate::embed::has_embed_write_back(
                flags,
                flags.contains(HookType::DIRECT_READ),
                raw_has_embed_fun(&state.raw),
                state.raw.padding,
            );
            if !has_write_back {
                kind &= !HookType::EMBED_ABLE.bits();
            } else if crate::embed::embed_length_gate(flags, payload.len()) {
                let translated_ok = {
                    let cache = TRANSLATE_CACHE.lock().expect("translate cache poisoned");
                    crate::embed::check_translated_ok(payload, &cache)
                };
                let plan = crate::embed::embed_plan(flags, payload.len(), translated_ok);
                if !plan.keep_embed_able {
                    kind &= !HookType::EMBED_ABLE.bits();
                }
                if plan.wait && check_embed_gate(tp) {
                    let asked = RawHookParam {
                        detected_codepage: state.detected_codepage,
                        ..raw
                    };
                    let mut trip = EmbedRoundTrip::new(&asked, state.line_separator.clone());
                    if plan.keep_embed_able && !trip.prepare_to_ask(payload) {
                        kind &= !HookType::EMBED_ABLE.bits();
                    }
                    round_trip = Some(trip);
                }
            } else {
                kind &= !HookType::EMBED_ABLE.bits();
            }
        }
        let codepage = state.detected_codepage;
        let written = SERIALIZE_SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            serialize_text_output(&mut scratch, &tp, &raw, kind, payload, codepage).map_err(
                |error| match error {
                    crate::protocol::ProtocolError::PayloadTooLarge { .. } => {
                        TextSinkError::Failed("payload exceeds TEXT_BUFFER_SIZE")
                    }
                    _ => TextSinkError::Failed("message serialization failed"),
                },
            )
        })?;

        let io = self.io.read().expect("session io lock poisoned").clone();
        let Some(io) = io else {
            return Err(TextSinkError::Failed("no attached pipe"));
        };
        let delivered = SERIALIZE_SCRATCH.with(|scratch| {
            let scratch = scratch.borrow_mut();
            io.write_text(&scratch[..written])
        });
        if !delivered {
            return Err(TextSinkError::Failed("hook pipe write failed"));
        }
        drop(io);
        if let Some(trip) = round_trip
            && let Some(translated) = trip.finish(tp, payload)
        {
            EMBED_RESPONSE.with(|response| {
                *response.borrow_mut() = Some((event.hook.address, translated));
            });
        }
        Ok(())
    }

    fn respond(&self, event: &TextEvent) -> Result<Option<Vec<u8>>, TextSinkError> {
        Ok(EMBED_RESPONSE.with(|response| {
            let mut response = response.borrow_mut();
            match response.take() {
                Some((address, translated)) if address == event.hook.address => Some(translated),
                _ => None,
            }
        }))
    }
}

static TRANSLATE_CACHE: std::sync::LazyLock<Mutex<crate::embed::TranslateCache>> =
    std::sync::LazyLock::new(|| Mutex::new(crate::embed::TranslateCache::new()));

fn raw_has_embed_fun(raw: &RawHookParam) -> bool {
    let name = String::from_utf8_lossy(crate::host::wire::nul_terminated_u8(&raw.name));
    crate::engine::config::HookConfig::EMBED_FUN_NAMES
        .iter()
        .any(|&known| known == name)
}

fn zero_shared_translated_text() {
    let view = crate::dllmain::shared_mem_view();
    if view.is_null() {
        return;
    }
    unsafe {
        (*view).text = [0u16; 1000];
    }
}

fn check_embed_gate(tp: ThreadParam) -> bool {
    let view = crate::dllmain::shared_mem_view();
    if view.is_null() {
        return false;
    }

    let shared = unsafe { &*view };
    let selected = crate::embed::thread_selected(
        shared
            .embed_tps
            .iter()
            .map(|slot| (slot.used != 0, slot.tp))
            .collect::<Vec<_>>()
            .as_slice(),
        tp,
    );
    let pause_key = pause_key_pressed();
    crate::embed::embed_able(true, selected, pause_key, shared.fast_skip_ignore != 0)
}

#[cfg(windows)]
fn key_pressed(vk: i32) -> bool {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState;

    key_state_pressed(unsafe { GetKeyState(vk) })
}

const KEY_DOWN_MASK: i16 = 0x00f0;

pub(crate) fn key_state_pressed(state: i16) -> bool {
    state & KEY_DOWN_MASK != 0
}

#[cfg(windows)]
fn pause_key_pressed() -> bool {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{VK_CONTROL, VK_RETURN, VK_SHIFT};

    crate::embed::pause_key_held(
        key_pressed(VK_CONTROL as i32),
        key_pressed(VK_SHIFT as i32),
        key_pressed(VK_RETURN as i32),
    )
}

#[cfg(not(windows))]
fn pause_key_pressed() -> bool {
    false
}

#[cfg(windows)]
pub(super) struct WinCodepageConverter;

#[cfg(windows)]
impl crate::dyncodec::CodepageConverter for WinCodepageConverter {
    fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
        use windows_sys::Win32::Globalization::MultiByteToWideChar;
        if bytes.is_empty() {
            return Some(Vec::new());
        }
        let len = unsafe {
            MultiByteToWideChar(
                codepage,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                std::ptr::null_mut(),
                0,
            )
        };
        if len == 0 {
            return None;
        }
        let mut out = vec![0u16; len as usize];
        let written = unsafe {
            MultiByteToWideChar(
                codepage,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                out.as_mut_ptr(),
                len,
            )
        };
        if written == 0 {
            None
        } else {
            out.truncate(written as usize);
            Some(out)
        }
    }

    fn from_wide(&self, codepage: u32, text: &[u16]) -> Vec<u8> {
        use windows_sys::Win32::Globalization::WideCharToMultiByte;
        if text.is_empty() {
            return Vec::new();
        }
        let len = unsafe {
            WideCharToMultiByte(
                codepage,
                0,
                text.as_ptr(),
                text.len() as i32,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        if len == 0 {
            return Vec::new();
        }
        let mut out = vec![0u8; len as usize];
        let written = unsafe {
            WideCharToMultiByte(
                codepage,
                0,
                text.as_ptr(),
                text.len() as i32,
                out.as_mut_ptr(),
                len as i32,
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        if written == 0 {
            Vec::new()
        } else {
            out.truncate(written as usize);
            out
        }
    }

    fn get_acp(&self) -> u32 {
        unsafe { windows_sys::Win32::Globalization::GetACP() }
    }
}

#[cfg(windows)]
struct NotifyEvent {
    name: String,
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl NotifyEvent {
    fn open(name: &str) -> Option<Self> {
        use windows_sys::Win32::System::Threading::CreateEventW;
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, wide.as_ptr()) };
        (!handle.is_null()).then(|| Self {
            name: name.to_string(),
            handle,
        })
    }

    fn wait(&self, timeout_ms: u32) -> bool {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        unsafe { WaitForSingleObject(self.handle, timeout_ms) == WAIT_OBJECT_0 }
    }
}

#[cfg(windows)]
impl Drop for NotifyEvent {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.handle) };
    }
}

#[cfg(windows)]
pub(crate) struct LiveEmbedHost {
    raw: RawHookParam,
    deadline: Option<std::time::Instant>,
    notify_event: Option<NotifyEvent>,
    line_separator: Arc<[u16]>,
    flags: HookType,
    pid: u32,
    converter: WinCodepageConverter,
}

#[cfg(windows)]
impl LiveEmbedHost {
    pub(crate) fn new(raw: &RawHookParam, line_separator: Arc<[u16]>) -> Self {
        Self {
            flags: HookType::from_bits_truncate(raw.hook_type),
            raw: *raw,
            deadline: None,
            notify_event: None,
            line_separator,
            pid: current_process_id(),
            converter: WinCodepageConverter,
        }
    }

    pub(crate) fn open_notify_event(&mut self, payload: &[u8]) -> bool {
        self.notify_event = crate::embed::notify_event_name_for(self, payload)
            .and_then(|name| NotifyEvent::open(&name));
        self.notify_event.is_some()
    }

    fn remaining_ms(&self) -> u32 {
        self.deadline.map_or(0, |deadline| {
            deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_millis()
                .min(u128::from(u32::MAX)) as u32
        })
    }

    fn shared_snapshot(&self) -> Option<crate::embed::EmbedSharedState<'_>> {
        let view = crate::dllmain::shared_mem_view();
        if view.is_null() {
            return None;
        }

        let shared = unsafe { &*view };
        let text = nul_terminated_u16(&shared.text);
        let display_mode = crate::embed::display_mode_from_wire(shared.display_mode);
        Some(crate::embed::EmbedSharedState {
            codepage: shared.codepage,
            clear_text: shared.clear_text != 0,
            text,
            wait_time: self.remaining_ms(),
            display_mode,
            fast_skip_ignore: shared.fast_skip_ignore != 0,
            host_connected: true,
        })
    }
}

#[cfg(windows)]
impl crate::embed::EmbedHost for LiveEmbedHost {
    fn shared_state(&self) -> crate::embed::EmbedSharedState<'_> {
        self.shared_snapshot()
            .unwrap_or(crate::embed::EmbedSharedState {
                codepage: 0,
                clear_text: false,
                text: &[],
                wait_time: 0,
                display_mode: crate::embed::DisplayMode::Trans,
                fast_skip_ignore: false,
                host_connected: false,
            })
    }

    fn control_pressed(&self) -> bool {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_CONTROL;

        key_pressed(VK_CONTROL as i32)
    }

    fn shift_pressed(&self) -> bool {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_SHIFT;

        key_pressed(VK_SHIFT as i32)
    }

    fn return_pressed(&self) -> bool {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_RETURN;

        key_pressed(VK_RETURN as i32)
    }

    fn wait_event(&mut self, event_name: &str, timeout_ms: u32) -> bool {
        if self
            .notify_event
            .as_ref()
            .is_none_or(|event| event.name != event_name)
        {
            self.notify_event = NotifyEvent::open(event_name);
        }
        self.notify_event
            .as_ref()
            .is_some_and(|event| event.wait(timeout_ms.min(self.remaining_ms())))
    }

    fn thread_selected(&self, tp: ThreadParam) -> bool {
        let view = crate::dllmain::shared_mem_view();
        if view.is_null() {
            return false;
        }

        let shared = unsafe { &*view };
        crate::embed::thread_selected(
            shared
                .embed_tps
                .iter()
                .map(|slot| (slot.used != 0, slot.tp))
                .collect::<Vec<_>>()
                .as_slice(),
            tp,
        )
    }

    fn solve_font(&mut self, embed_hook_font: crate::embed::HookFontType) {
        struct HostFontAttach;
        impl crate::embed::FontAttachHost for HostFontAttach {
            fn set_disable_font_switch(&mut self) {
                crate::hijackfuns::set_disable_font_switch();
            }
            fn attach_function(&mut self, flags: crate::embed::HookFontType) {
                let Some(session) = crate::host::live_session() else {
                    return;
                };
                let Some(io) = session.current_io() else {
                    return;
                };
                let _ = crate::host::evidence::install_font_hooks(&session, io, flags);
            }
            fn set_disable_mbwc(&mut self) {}
            fn set_disable_wcmb(&mut self) {}
            fn take_patch_fun(&mut self) -> Option<fn()> {
                crate::host::evidence::renpy_font_patch_callback()
            }
            fn set_dont_detach(&mut self) {
                crate::dllmain::DONT_DETACH.store(true, Ordering::SeqCst);
            }
            fn patch_fun_ptrs_patch_once(&mut self) {}
        }
        let mut host = HostFontAttach;
        crate::embed::solve_font(&mut host, embed_hook_font);
    }

    fn line_separator(&self) -> &[u16] {
        &self.line_separator
    }

    fn hook_flags(&self) -> HookType {
        self.flags
    }

    fn hp_codepage(&self) -> u32 {
        self.raw.codepage
    }

    fn hp_is_ascii(&self) -> bool {
        !self
            .flags
            .intersects(HookType::CODEC_UTF8 | HookType::CODEC_UTF16 | HookType::CODEC_UTF32)
    }

    fn embed_hook_font(&self) -> crate::embed::HookFontType {
        crate::embed::HookFontType::from_bits_truncate(self.raw.embed_hook_font as u32)
    }

    fn detected_codepage(&self) -> u32 {
        self.raw.detected_codepage
    }

    fn process_id(&self) -> u32 {
        self.pid
    }

    fn with_codec(
        &mut self,
        f: &mut dyn FnMut(
            &mut crate::dyncodec::DynamicShiftJisCodec,
            &dyn crate::dyncodec::CodepageConverter,
        ) -> crate::filters::FilterBuffer,
    ) -> crate::filters::FilterBuffer {
        crate::hijackfuns::with_live_font_codec(|codec, convert| f(codec, convert))
    }

    fn converter(&self) -> &dyn crate::dyncodec::CodepageConverter {
        &self.converter
    }
}

struct GlobalTranslateCache;

impl crate::embed::TranslateCacheAccess for GlobalTranslateCache {
    fn lookup(&mut self, hash: u64) -> Option<Vec<u16>> {
        TRANSLATE_CACHE
            .lock()
            .expect("translate cache poisoned")
            .lookup(hash)
    }

    fn store(&mut self, hash: u64, translation: Vec<u16>) {
        TRANSLATE_CACHE
            .lock()
            .expect("translate cache poisoned")
            .store(hash, translation);
    }
}

pub(crate) struct TranslationSlot {
    taken: Mutex<bool>,
    released: std::sync::Condvar,
}

pub(crate) struct TranslationSlotGuard<'a>(&'a TranslationSlot);

static SHARED_TRANSLATION: TranslationSlot = TranslationSlot::new();

impl TranslationSlot {
    pub(crate) const fn new() -> Self {
        Self {
            taken: Mutex::new(false),
            released: std::sync::Condvar::new(),
        }
    }

    pub(crate) fn take_before(
        &self,
        deadline: std::time::Instant,
    ) -> Option<TranslationSlotGuard<'_>> {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let (mut taken, _) = self
            .released
            .wait_timeout_while(self.taken.lock_ignore_poison(), remaining, |taken| *taken)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *taken {
            return None;
        }
        if std::time::Instant::now() >= deadline {
            self.released.notify_one();
            return None;
        }
        *taken = true;
        Some(TranslationSlotGuard(self))
    }
}

impl Drop for TranslationSlotGuard<'_> {
    fn drop(&mut self) {
        *self.0.taken.lock_ignore_poison() = false;
        self.0.released.notify_one();
    }
}

struct EmbedRoundTrip {
    host: LiveEmbedHost,
    slot: Option<TranslationSlotGuard<'static>>,
}

impl EmbedRoundTrip {
    fn new(raw: &RawHookParam, line_separator: Arc<[u16]>) -> Self {
        Self {
            host: LiveEmbedHost::new(raw, line_separator),
            slot: None,
        }
    }

    fn prepare_to_ask(&mut self, payload: &[u8]) -> bool {
        let deadline = std::time::Instant::now() + shared_wait_time();
        let Some(slot) = SHARED_TRANSLATION.take_before(deadline) else {
            return false;
        };
        if !self.host.open_notify_event(payload) {
            return false;
        }
        zero_shared_translated_text();
        self.host.deadline = Some(deadline);
        self.slot = Some(slot);
        true
    }

    fn finish(mut self, tp: ThreadParam, payload: &[u8]) -> Option<Vec<u8>> {
        run_embed_round_trip(&mut self.host, tp, payload)
    }
}

fn shared_wait_time() -> std::time::Duration {
    let view = crate::dllmain::shared_mem_view();
    if view.is_null() {
        return std::time::Duration::ZERO;
    }
    std::time::Duration::from_millis(u64::from(unsafe { (*view).wait_time }))
}

fn run_embed_round_trip(
    host: &mut LiveEmbedHost,
    tp: ThreadParam,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let raw = host.raw;
    let mut cache = GlobalTranslateCache;
    let outcome = crate::embed::wait_for_notify(host, tp, payload, &mut cache);
    match outcome {
        crate::embed::WaitForNotifyOutcome::Translated(bytes) => Some(bytes),
        crate::embed::WaitForNotifyOutcome::ClearText => {
            let shared_codepage = host.shared_snapshot().map_or(0, |state| state.codepage);
            let host_codepage = if raw.codepage != 0 {
                raw.codepage
            } else if shared_codepage != 0 {
                shared_codepage
            } else {
                raw.detected_codepage
            };
            Some(crate::embed::clear_text_filler(
                HookType::from_bits_truncate(raw.hook_type),
                host_codepage,
            ))
        }
        _ => None,
    }
}
