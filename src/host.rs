use crate::backend::inline::InlineHook;
use crate::discovery::BytePattern;
use crate::engine::Architecture;

const CP_UTF8: u32 = 65001;
use crate::engine::config::SourceEncoding;
#[cfg(target_arch = "x86_64")]
use crate::engine::config::X64StackSlot;
#[cfg(target_arch = "x86")]
use crate::engine::config::X86StackSlot;
use crate::engine::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register, SplitSpec,
    StackSlot,
};
use crate::engine::hijack::{self, HijackAttach, HijackInputs};
use crate::engine::{DetectionEvidence, ExportEvidence, ExportSymbol, ScanEvidence, ScanRange};
use crate::hijackfuns::{self, PcHookInstaller};
use crate::hookcode::{self, AddressToModule};
use crate::params::{HookType, JitType, RawHookParam};
use crate::protocol::{
    self, COMPATIBLE_SIG_BYTES, HOOK_PIPE, HOST_PIPE, HostCommand, HostInfo, PIPE_AVAILABLE_EVENT,
    PIPE_BUFFER_SIZE, SearchParam, TEXT_BUFFER_SIZE, ThreadParam, VERSION_WIRE_SIZE,
    serialize_text_output,
};
use crate::registry::{HookId, HookRegistry};
use crate::sync::{LockExt, RwLockExt};
use crate::text::{
    SharedTextSink, TextEvent, TextReadMode, TextReadOptions, TextSink, TextSinkError,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

mod dispatch;
mod embed;
pub(super) mod evidence;
#[cfg(windows)]
mod jsbridge;
mod kirikiri;
mod pipe;
mod wire;
pub use dispatch::{communication_initialize, handle_command, pump_one_command};
#[cfg(test)]
pub(crate) use embed::LiveEmbedHost;
pub use embed::PipeTextSink;
pub use pipe::WinPipeIo;
pub(crate) use wire::nul_terminated_u16;
pub use wire::{
    HostHookError, IoSlot, ModuleResolver, PipeIo, WinModuleResolver, raw_hook_to_config,
    resolve_hook_address,
};
#[cfg(test)]
pub(crate) use wire::{nul_terminated_u8, parse_ordinal};

#[path = "search.rs"]
mod search;

#[cfg(all(windows, test))]
pub(crate) use search::do_send;
#[cfg(all(windows, test))]
pub(crate) use search::{clear_delay_insert, delay_insert_snapshot, shared_mem_address_list};
pub fn register_live_session(session: &Arc<HostSession>) {
    search::register_live_session(session);
}

pub fn live_session() -> Option<Arc<HostSession>> {
    search::live_session()
}

const MAX_HOOK: usize = 2500;

const PIPE_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const RESIDENT_THREAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

pub const MESSAGE_SIZE: usize = 500;

static USER_HOOK_COUNTER: AtomicUsize = AtomicUsize::new(0);

const MAX_WIRE_LINE_SEPARATOR_UNITS: usize = 1024;

fn copy_wire_line_separator(pointer: u64) -> Option<Arc<[u16]>> {
    let Ok(address) = usize::try_from(pointer) else {
        return None;
    };
    if address == 0 || address % 2 != 0 {
        return None;
    }
    let span = crate::discovery::readable_span_from(address)?;
    let byte_len = span.len().min(MAX_WIRE_LINE_SEPARATOR_UNITS * 2);
    if byte_len == 0 {
        return Some(Arc::from([]));
    };
    let mut bytes = vec![0u8; byte_len];
    let mut bytes_read = 0usize;
    let success = unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
            windows_sys::Win32::System::Threading::GetCurrentProcess(),
            address as *const std::ffi::c_void,
            bytes.as_mut_ptr() as *mut std::ffi::c_void,
            byte_len,
            &raw mut bytes_read,
        )
    };
    if success == 0 {
        return None;
    }
    let bytes_read = bytes_read.min(bytes.len()) & !1;
    let units: Vec<u16> = bytes
        .get(..bytes_read)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    Some(Arc::from(nul_terminated_u16(&units)))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireHookState {
    pub raw: RawHookParam,
    pub detected_codepage: u32,
    line_separator: Arc<[u16]>,
    wire_line_separator: Option<Arc<[u16]>>,
}

impl WireHookState {
    pub fn new(raw: RawHookParam) -> Self {
        let wire_line_separator = copy_wire_line_separator(raw.line_separator);
        Self {
            raw,
            detected_codepage: 0,
            line_separator: wire_line_separator.clone().unwrap_or_else(|| Arc::from([])),
            wire_line_separator,
        }
    }

    pub fn line_separator(&self) -> &[u16] {
        &self.line_separator
    }

    fn effective_line_separator(&self, fallback: &'static [u16]) -> Arc<[u16]> {
        self.wire_line_separator
            .clone()
            .unwrap_or_else(|| Arc::from(fallback))
    }

    fn with_effective_line_separator(mut self, line_separator: Arc<[u16]>) -> Self {
        self.line_separator = line_separator;
        self
    }
}

#[derive(Clone)]
struct WireStateView(Arc<RwLock<HashMap<usize, WireHookState>>>);

impl WireStateView {
    fn get(&self, address: usize) -> Option<WireHookState> {
        self.0.read_ignore_poison().get(&address).cloned()
    }
}

struct HookLifecycleStore {
    registry: Arc<Mutex<HookRegistry>>,
    wire: Arc<RwLock<HashMap<usize, WireHookState>>>,
    ids: Arc<Mutex<HashMap<usize, HookId>>>,
    configs: Arc<Mutex<HashMap<usize, (HookConfig, RawHookParam)>>>,
    removed: Arc<Mutex<HashMap<usize, (HookConfig, RawHookParam)>>>,
    install_gate: Arc<Mutex<()>>,
}

struct InstallRequest {
    address: usize,
    config: HookConfig,
    wire_raw: RawHookParam,
    replace_existing: bool,
}

impl HookLifecycleStore {
    fn new() -> Arc<Self> {
        Arc::new_cyclic(|weak: &std::sync::Weak<Self>| {
            let mut registry = HookRegistry::new();
            let owner = weak.clone();
            registry.set_remove_observer(Arc::new(move |address| {
                if let Some(store) = owner.upgrade() {
                    store.on_registry_removed(address);
                }
            }));
            Self {
                registry: Arc::new(Mutex::new(registry)),
                wire: Arc::new(RwLock::new(HashMap::new())),
                ids: Arc::new(Mutex::new(HashMap::new())),
                configs: Arc::new(Mutex::new(HashMap::new())),
                removed: Arc::new(Mutex::new(HashMap::new())),
                install_gate: Arc::new(Mutex::new(())),
            }
        })
    }

    fn on_registry_removed(&self, address: usize) {
        self.ids.lock_ignore_poison().remove(&address);
        self.wire.write_ignore_poison().remove(&address);
        self.configs.lock_ignore_poison().remove(&address);
        crate::install::uninstall_candidate(address);
        SEND_ERROR_LATCHED.lock_ignore_poison().remove(&address);
        erase_jit_record(address);
    }

    unsafe fn install(
        &self,
        request: InstallRequest,
        sink: SharedTextSink,
        on_fatal: Option<crate::install::ReaderFailure>,
        announce: impl FnOnce(),
    ) -> crate::backend::HookResult<HookId> {
        let InstallRequest {
            address,
            config,
            wire_raw,
            replace_existing,
        } = request;
        let _gate = self.install_gate.lock_ignore_poison();
        if !replace_existing && self.contains_locked(address) {
            return Err(crate::backend::HookError::AlreadyInstalled(address));
        }
        if replace_existing {
            self.remove_locked(address)?;
        }
        let wire_state = WireHookState::new(wire_raw);
        let line_separator = wire_state.effective_line_separator(config.line_separator);
        self.wire.write_ignore_poison().insert(
            address,
            wire_state.with_effective_line_separator(line_separator.clone()),
        );

        let result = (|| {
            let mut registry = self.registry.lock_ignore_poison();
            if config.is_direct_read() {
                let param = config
                    .hook_param(address)
                    .ok_or(crate::backend::HookError::InvalidAddress)?;
                unsafe {
                    crate::install::install_direct_read_with_separator(
                        &mut registry,
                        address,
                        config,
                        param,
                        sink,
                        on_fatal,
                        line_separator,
                    )
                }
            } else if config.hook_type.contains(HookType::BREAK_POINT) {
                let param = config
                    .hook_param(address)
                    .ok_or(crate::backend::HookError::InvalidAddress)?;
                unsafe {
                    crate::install::install_breakpoint_send_with_separator(
                        &mut registry,
                        address,
                        config,
                        param,
                        sink,
                        line_separator,
                    )
                }
            } else {
                let param = config.hook_param(address).map(|mut param| {
                    param.user_value = wire_raw.user_value as usize;
                    param
                });
                unsafe {
                    crate::install::install_candidate_with_param(
                        &mut registry,
                        HookCandidate { address, config },
                        param,
                        sink,
                        line_separator,
                    )
                }
            }
        })();
        match result {
            Ok(id) => {
                self.ids.lock_ignore_poison().insert(address, id);
                self.removed.lock_ignore_poison().remove(&address);
                self.configs
                    .lock_ignore_poison()
                    .insert(address, (config, wire_raw));
                if wire_raw.emu_addr != 0 {
                    #[cfg(windows)]
                    search::record_jit_hook(wire_raw);
                }
                announce();
                Ok(id)
            }
            Err(error) => {
                self.wire.write_ignore_poison().remove(&address);
                crate::install::uninstall_candidate(address);
                Err(error)
            }
        }
    }

    fn remove(
        &self,
        address: usize,
        announce: impl FnOnce(&str),
    ) -> crate::backend::HookResult<()> {
        let _gate = self.install_gate.lock_ignore_poison();
        if let Some(name) = self.remove_locked(address)? {
            announce(&name);
        }
        Ok(())
    }

    fn remove_failed_reader(
        &self,
        address: usize,
        wake: &crate::registry::PollWake,
        announce: impl FnOnce(&str),
    ) -> crate::backend::HookResult<()> {
        let _gate = self.install_gate.lock_ignore_poison();
        if !wake.is_stopped()
            && let Some(name) = self.remove_locked(address)?
        {
            announce(&name);
        }
        Ok(())
    }

    fn remove_locked(&self, address: usize) -> crate::backend::HookResult<Option<String>> {
        let id = self.ids.lock_ignore_poison().get(&address).copied();
        let prior = self
            .wire
            .read_ignore_poison()
            .get(&address)
            .map(|state| state.raw);
        let definition = self.configs.lock_ignore_poison().get(&address).copied();
        let removal = id.map(|id| self.registry.lock_ignore_poison().remove(id));
        match removal {
            Some(Ok(())) => {}
            None | Some(Err(crate::backend::HookError::NotInstalled(_))) => {
                self.on_registry_removed(address);
            }
            Some(Err(error)) => return Err(error),
        }
        if let Some(definition) = definition {
            self.removed
                .lock_ignore_poison()
                .insert(address, definition);
        }
        Ok((id.is_some() || prior.is_some())
            .then(|| prior.as_ref().map(raw_name_string).unwrap_or_default()))
    }

    fn clear_all(&self) {
        let _gate = self.install_gate.lock_ignore_poison();
        let mut addresses: HashSet<_> = self.wire.read_ignore_poison().keys().copied().collect();
        addresses.extend(self.ids.lock_ignore_poison().keys().copied());
        for address in addresses {
            if let Err(error) = self.remove_locked(address) {
                crate::dllmain::debug_log(&format!("hook at {address:#x} stays: {error}"));
            }
        }
        self.removed.lock_ignore_poison().clear();
    }

    fn contains(&self, address: usize) -> bool {
        let _gate = self.install_gate.lock_ignore_poison();
        self.contains_locked(address)
    }

    fn contains_locked(&self, address: usize) -> bool {
        self.ids.lock_ignore_poison().contains_key(&address)
            || self.wire.read_ignore_poison().contains_key(&address)
    }

    #[cfg(test)]
    fn record_wire_for_test(&self, address: usize, state: WireHookState) {
        self.wire.write_ignore_poison().insert(address, state);
    }

    #[cfg(test)]
    fn registry_for_test(&self) -> Arc<Mutex<HookRegistry>> {
        self.registry.clone()
    }

    #[cfg(test)]
    fn kind_for_test(&self, id: HookId) -> Option<crate::registry::HookKind> {
        self.registry.lock_ignore_poison().kind(id)
    }

    fn wire_state(&self, address: usize) -> Option<WireHookState> {
        self.wire_view().get(address)
    }

    fn wire_view(&self) -> WireStateView {
        WireStateView(self.wire.clone())
    }

    fn mark_hook_return(&self, address: usize) {
        if let Some(state) = self.wire.write_ignore_poison().get_mut(&address) {
            state.raw.hook_type &= !(HookType::HOOK_RETURN).bits();
            state.raw.hook_type |= HookType::HOOK_EMPTY.bits();
        }
    }

    fn set_detected_codepage(&self, address: usize, codepage: u32) {
        if let Some(state) = self.wire.write_ignore_poison().get_mut(&address)
            && state.detected_codepage == 0
        {
            state.detected_codepage = codepage;
        }
    }

    fn mark_known_unstable(&self, address: usize) {
        if let Some(state) = self.wire.write_ignore_poison().get_mut(&address) {
            state.raw.hook_type |= HookType::KNOWN_UNSTABLE.bits();
        }
    }

    fn installed_count(&self) -> usize {
        self.registry.lock_ignore_poison().len()
    }

    fn take_removed(&self) -> Vec<(usize, HookConfig, RawHookParam)> {
        std::mem::take(&mut *self.removed.lock_ignore_poison())
            .into_iter()
            .map(|(address, (config, raw))| (address, config, raw))
            .collect()
    }
}

static CHECK_FILES: std::sync::LazyLock<Mutex<Vec<String>>> =
    std::sync::LazyLock::new(|| Mutex::new(Vec::new()));

pub fn check_files() -> Vec<String> {
    CHECK_FILES
        .lock()
        .expect("check file vector poisoned")
        .clone()
}

pub mod lang_key {
    pub const INSERTING_HOOK: i32 = 0;
    pub const REMOVING_HOOK: i32 = 1;
    pub const TOO_MANY_HOOKS: i32 = 2;
    pub const HOOK_SEARCH_STARTING: i32 = 3;
    pub const HOOK_SEARCH_INITIALIZING: i32 = 4;
    pub const NOT_ENOUGH_TEXT: i32 = 5;
    pub const HOOK_SEARCH_INITIALIZED: i32 = 6;
    pub const MAKE_GAME_PROCESS_TEXT: i32 = 7;
    pub const HOOK_SEARCH_FINISHED: i32 = 8;
    pub const OUT_OF_RECORDS_RETRY: i32 = 9;
    pub const FUNC_MISSING: i32 = 10;
    pub const MODULE_MISSING: i32 = 11;
    pub const GARBAGE_MEMORY: i32 = 12;
    pub const SEND_ERROR: i32 = 13;
    pub const READ_ERROR: i32 = 14;
    pub const SEARCH_FOR_HOOKS_ERROR: i32 = 15;
    pub const RESULTS_NUM: i32 = 16;
    pub const HIJACK_ERROR: i32 = 17;
    pub const COULD_NOT_FIND: i32 = 18;
    pub const INVALID_LENGTH: i32 = 19;
    pub const INSERT_HOOK_FAILED: i32 = 20;
}

struct I18nEntry {
    default_raw: Vec<u8>,
    translation: Vec<u8>,
}

static I18N_TABLE: std::sync::LazyLock<Mutex<HashMap<i32, I18nEntry>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn i18n_register_default(key: i32, default_raw: &[u8]) {
    let mut table = I18N_TABLE.lock().expect("i18n table poisoned");
    let entry = table.entry(key).or_insert_with(|| I18nEntry {
        default_raw: Vec::new(),
        translation: Vec::new(),
    });
    entry.default_raw = default_raw.to_vec();
}

#[cfg(test)]
fn i18n_clear() {
    I18N_TABLE.lock().expect("i18n table poisoned").clear();
}

pub fn tr(key: i32) -> Vec<u8> {
    let table = I18N_TABLE.lock().expect("i18n table poisoned");
    match table.get(&key) {
        Some(entry) if !entry.translation.is_empty() => entry.translation.clone(),
        Some(entry) => entry.default_raw.clone(),
        None => Vec::new(),
    }
}

fn request_i18n_frame(key: i32, default_raw: &[u8]) -> Option<Vec<u8>> {
    crate::protocol::rpc_frame(
        crate::protocol::rpc_id::REQUEST_I18N,
        &[&key.to_le_bytes(), default_raw],
    )
}

pub(crate) fn store_i18n_response(lang_key: i32, result: Vec<u8>) {
    if result.is_empty() {
        return;
    }
    let mut table = I18N_TABLE.lock().expect("i18n table poisoned");
    let entry = table.entry(lang_key).or_insert_with(|| I18nEntry {
        default_raw: Vec::new(),
        translation: Vec::new(),
    });
    entry.translation = result;
}

pub struct HostSession {
    io_slot: IoSlot,
    lifecycle: Arc<HookLifecycleStore>,
    process_id: u32,
    modules: Box<dyn ModuleResolver>,

    hijacked: AtomicBool,
}

impl HostSession {
    #[cfg(windows)]
    pub fn new() -> Self {
        Self::new_with(None, Box::new(WinModuleResolver))
    }

    pub fn new_with(io: Option<Arc<dyn PipeIo>>, modules: Box<dyn ModuleResolver>) -> Self {
        let lifecycle = HookLifecycleStore::new();
        Self {
            io_slot: Arc::new(std::sync::RwLock::new(io)),
            process_id: current_process_id(),
            lifecycle,
            modules,
            hijacked: AtomicBool::new(false),
        }
    }

    pub fn process_id(&self) -> u32 {
        self.process_id
    }

    pub fn attach_io(&self, io: Arc<dyn PipeIo>) {
        crate::install::advance_trigger_generation();
        crate::engine::shinario::reset_shinario_filter_state();
        *self.io_slot.write().expect("session io lock poisoned") = Some(io);
        crate::install::start_dynamic_install_worker();
    }

    pub fn detach_io(&self) {
        crate::install::advance_trigger_generation();
        crate::engine::shinario::reset_shinario_filter_state();
        *self.io_slot.write().expect("session io lock poisoned") = None;
    }

    fn current_io(&self) -> Option<Arc<dyn PipeIo>> {
        self.io_slot
            .read()
            .expect("session io lock poisoned")
            .clone()
    }

    pub fn text_sink(&self) -> PipeTextSink {
        PipeTextSink::with_wire_view(
            self.io_slot.clone(),
            self.lifecycle.wire_view(),
            self.process_id,
        )
    }

    pub fn wire_state(&self, address: usize) -> Option<WireHookState> {
        self.lifecycle.wire_state(address)
    }

    pub fn installed_count(&self) -> usize {
        self.lifecycle.installed_count()
    }

    #[cfg(test)]
    fn record_wire_for_test(&self, address: usize, state: WireHookState) {
        self.lifecycle.record_wire_for_test(address, state);
    }

    #[cfg(test)]
    fn registry_for_test(&self) -> Arc<Mutex<HookRegistry>> {
        self.lifecycle.registry_for_test()
    }

    #[cfg(test)]
    fn kind_for_test(&self, id: HookId) -> Option<crate::registry::HookKind> {
        self.lifecycle.kind_for_test(id)
    }

    pub fn run(&self, io: Arc<dyn PipeIo>) {
        let mut files = Vec::new();
        let mut dispatch =
            |io: &Arc<dyn PipeIo>, command: HostCommand| handle_command(self, io, command);
        if !communication_initialize(&io, &mut files, &mut dispatch) {
            return;
        }
        self.attach_io(io.clone());
        CHECK_FILES
            .lock()
            .expect("check file vector poisoned")
            .extend(files);

        if !self
            .hijacked
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            evidence::hijack_on_connect(self, &io);
        }
        let mut buffer = [0u8; PIPE_BUFFER_SIZE];
        while let Some(count) = io.read_host(&mut buffer) {
            if count == 0 {
                break;
            }

            let Ok((id, command)) = crate::protocol::dispatch_host_rpc(&buffer[..count]) else {
                continue;
            };
            if id == protocol::rpc_id::DETACH {
                break;
            }
            if let Some(command) = command
                && !handle_command(self, &io, command)
            {
                break;
            }
        }
    }

    pub fn clear_all(&self) {
        crate::install::invalidate_trigger_generation(|| self.lifecycle.clear_all());
        self.hijacked.store(false, Ordering::SeqCst);
    }
}

#[cfg(windows)]
impl Default for HostSession {
    fn default() -> Self {
        Self::new()
    }
}

fn current_process_id() -> u32 {
    unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }
}

fn new_hook(session: &HostSession, io: &Arc<dyn PipeIo>, raw: &RawHookParam) {
    let flags = HookType::from_bits_truncate(raw.hook_type);
    let retry = !flags.contains(HookType::BREAK_POINT) && common_shared_try_veh_hook();

    if attempt_install(session, io, *raw, retry) {
        return;
    }
    if !retry {
        return;
    }

    let mut retried = *raw;
    retried.hook_type |= HookType::BREAK_POINT.bits();
    let _ = attempt_install(session, io, retried, false);
}

fn set_raw_name(raw: &mut RawHookParam, name: String) {
    let bytes = name.as_bytes();
    let take = bytes.len().min(crate::protocol::HOOK_NAME_SIZE - 1);
    raw.name[..take].copy_from_slice(&bytes[..take]);
    raw.name[take..].fill(0);
}

fn common_shared_try_veh_hook() -> bool {
    let view = crate::dllmain::shared_mem_view();
    !view.is_null() && unsafe { (*view).try_veh_hook != 0 }
}

fn attempt_install(
    session: &HostSession,
    io: &Arc<dyn PipeIo>,
    mut raw: RawHookParam,
    silentlyfail: bool,
) -> bool {
    if raw.address == 0 && raw.jittype != JitType::PC && raw.jittype != JitType::UNITY {
        let mapped = search::jit_address_snapshot()
            .into_iter()
            .find(|entry| entry.em_addr == raw.emu_addr);
        match mapped {
            None => {
                delay_insert_add(io, raw);
                return true;
            }
            Some(entry) => {
                raw.function.fill(0);
                raw.module.fill(0);
                raw.hook_type &= !(HookType::MODULE_OFFSET.bits());
                raw.jittype = entry.jittype;
                raw.address = entry.jit_addr as u64;
            }
        }
    }
    let Some(address) = resolve_hook_address(&raw, &*session.modules) else {
        if !silentlyfail {
            host_log(
                io,
                HostInfo::Console,
                b"hook rejected: module or function not found (MODULE_OFFSET/FUNCTION_OFFSET)",
            );
        }
        return false;
    };
    if address == 0 {
        if !silentlyfail {
            host_log(
                io,
                HostInfo::Console,
                b"hook rejected: resolved address is null",
            );
        }
        return false;
    }
    let config = match raw_hook_to_config(&raw) {
        Ok(config) => config,
        Err(error) => {
            if !silentlyfail {
                host_log(
                    io,
                    HostInfo::Console,
                    format!("hook rejected at {address:#x}: {error}").as_bytes(),
                );
            }
            return false;
        }
    };
    match install_with_wire(session, address, config, raw) {
        Ok(_) => {
            host_log(
                io,
                HostInfo::Console,
                format!("hook installed: {} at {address:#x}", config.name).as_bytes(),
            );
            true
        }
        Err(error) => {
            if !silentlyfail {
                host_log(
                    io,
                    HostInfo::Console,
                    format!("hook install failed at {address:#x}: {error}").as_bytes(),
                );
            }
            false
        }
    }
}

pub(crate) fn handle_hook_return(old_address: usize, retaddr: usize) {
    let Some(session) = live_session() else {
        return;
    };
    let Some(wire_state) = session.wire_state(old_address) else {
        return;
    };

    let (next, _old) = crate::embed::hook_return(&wire_state.raw, retaddr);
    if next.address == 0 || next.address == old_address as u64 {
        return;
    }

    crate::install::mark_hook_empty(old_address);
    session.lifecycle.mark_hook_return(old_address);

    if let Some(io) = session.current_io() {
        attempt_install(&session, &io, next, false);
    }
}

fn delay_insert_add(io: &Arc<dyn PipeIo>, hp: RawHookParam) {
    search::queue_delay_insert(io, hp);
}

fn raw_name_string(raw: &RawHookParam) -> String {
    String::from_utf8_lossy(
        &raw.name[..raw
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw.name.len())],
    )
    .into_owned()
}

fn install_with_wire(
    session: &HostSession,
    address: usize,
    config: HookConfig,
    wire_raw: RawHookParam,
) -> crate::backend::HookResult<HookId> {
    install_with_wire_core(session, address, config, wire_raw, true)
}

fn install_with_wire_core(
    session: &HostSession,
    address: usize,
    config: HookConfig,
    wire_raw: RawHookParam,
    replace_existing: bool,
) -> crate::backend::HookResult<HookId> {
    if session.installed_count() >= MAX_HOOK && !session.lifecycle.contains(address) {
        let io = session.current_io();
        if let Some(io) = &io {
            host_log(io, HostInfo::Warning, &tr(lang_key::TOO_MANY_HOOKS));
        }
        return Err(crate::backend::HookError::RegistryCapacity);
    }
    let on_fatal = if config.is_direct_read() {
        let lifecycle = Arc::clone(&session.lifecycle);
        Some(Arc::new(move |wake: &crate::registry::PollWake| {
            let _ = lifecycle.remove_failed_reader(address, wake, |_| {
                notify_current_pipe_hook_removed(address);
            });
        }) as crate::install::ReaderFailure)
    } else {
        None
    };
    let code = hookcode::generate(&wire_raw, &SessionAddressResolver);
    let code_units: Vec<u16> = code.encode_utf16().collect();
    let announce = || {
        let Some(io) = session.current_io() else {
            return;
        };
        if wire_raw.emu_addr != 0 {
            host_log(
                &io,
                HostInfo::Console,
                format!("{:08X} => {:#x}", wire_raw.emu_addr, address).as_bytes(),
            );
        }
        notify_hook_inserting(&io, address, &code_units);
    };
    unsafe {
        session.lifecycle.install(
            InstallRequest {
                address,
                config,
                wire_raw,
                replace_existing,
            },
            Arc::new(session.text_sink()),
            on_fatal,
            announce,
        )
    }
}

pub(crate) fn install_trigger_candidates(
    candidates: Vec<HookCandidate>,
) -> crate::install::DynamicInstallReport {
    let Some(session) = live_session() else {
        return crate::install::DynamicInstallReport {
            requested: candidates.len(),
            failed: candidates.len(),
            ..Default::default()
        };
    };
    install_trigger_candidates_in(&session, candidates)
}

pub(crate) fn install_trigger_candidates_at(
    generation: u64,
    candidates: Vec<HookCandidate>,
) -> crate::install::DynamicInstallReport {
    let requested = candidates.len();
    crate::install::with_trigger_generation(generation, || install_trigger_candidates(candidates))
        .unwrap_or(crate::install::DynamicInstallReport {
            requested,
            failed: requested,
            ..Default::default()
        })
}

fn install_trigger_candidates_in(
    session: &HostSession,
    candidates: Vec<HookCandidate>,
) -> crate::install::DynamicInstallReport {
    let mut report = crate::install::DynamicInstallReport {
        requested: candidates.len(),
        ..Default::default()
    };
    let mut batch = HashSet::new();

    for candidate in candidates {
        let address = candidate.address;
        let duplicate = !batch.insert(address) || session.lifecycle.contains(address);
        if duplicate {
            report.duplicate += 1;
            continue;
        }
        let Some(param) = candidate.config.hook_param(address) else {
            report.failed += 1;
            continue;
        };
        let raw = RawHookParam::from(&param);
        match install_with_wire_core(session, address, candidate.config, raw, false) {
            Ok(_) => report.installed += 1,
            Err(crate::backend::HookError::AlreadyInstalled(_)) => report.duplicate += 1,
            Err(_) => report.failed += 1,
        }
    }
    report
}

fn notify_current_pipe_hook_removed(address: usize) {
    if let Some(session) = live_session()
        && let Some(io) = session.current_io()
    {
        notify_hook_removed(&io, address);
    }
}

fn remove_hook(session: &HostSession, io: &Arc<dyn PipeIo>, address: usize) {
    let removal = session.lifecycle.remove(address, |name| {
        if !name.is_empty() {
            let mut line = tr(lang_key::REMOVING_HOOK);
            line.push(b' ');
            line.extend_from_slice(name.as_bytes());
            host_log(io, HostInfo::Console, &line);
        }
        notify_hook_removed(io, address);
    });
    if let Err(error) = removal {
        host_log(
            io,
            HostInfo::Warning,
            format!("hook removal failed at {address:#x}: {error}").as_bytes(),
        );
    }
}

pub(crate) fn install_probe(
    session: &HostSession,
    io: &Arc<dyn PipeIo>,
    address: usize,
    slots: u32,
) {
    use crate::engine::Architecture;
    use crate::engine::config::{
        ExtractionSource, ExtractionSpec, HookConfig, Indirection, SourceEncoding, StackSlot,
    };

    #[cfg(target_arch = "x86")]
    const PROBE_STACK_SLOT: StackSlot = StackSlot::X86(crate::engine::config::X86StackSlot(0));
    #[cfg(target_arch = "x86_64")]
    const PROBE_STACK_SLOT: StackSlot = StackSlot::X64(crate::engine::config::X64StackSlot(0));

    let options = slots as usize;
    let slots = crate::engine::probe::probe_slots(options);
    let depth = crate::engine::probe::probe_depth(options);
    let config = HookConfig {
        architecture: Architecture::host(),
        name: "Probe",
        hook_type: HookType::CODEC_UTF16 | HookType::NO_CONTEXT | HookType::FULL_STRING,
        extraction: ExtractionSpec {
            source: ExtractionSource::Stack(PROBE_STACK_SLOT),
            encoding: SourceEncoding::Utf16,
            read: crate::text::TextReadOptions::null_terminated(4096),
            indirect: Indirection::Direct,
            length_offset: None,
            padding: 0,
        },
        split: None,
        filter: None,
        text_fun: Some(crate::engine::probe::probe_text_fun),
        line_separator: &[],
    };
    let Some(mut param) = config.hook_param(address) else {
        host_log(io, HostInfo::Warning, b"probe hook param build failed");
        return;
    };
    param.user_value = options;
    let raw = RawHookParam::from(&param);
    match install_with_wire_core(session, address, config, raw, true) {
        Ok(_) => host_log(
            io,
            HostInfo::Console,
            format!("probe installed at {address:x}: {slots} slots, depth {depth}").as_bytes(),
        ),
        Err(error) => host_log(
            io,
            HostInfo::Warning,
            format!("probe install failed at {address:x}: {error}").as_bytes(),
        ),
    }
}

pub(crate) fn restore_removed_hooks(session: &HostSession, io: &Arc<dyn PipeIo>) {
    let removed = session.lifecycle.take_removed();
    let total = removed.len();
    let mut restored = 0usize;
    for (address, config, raw) in removed {
        if install_with_wire_core(session, address, config, raw, false).is_ok() {
            restored += 1;
        }
    }
    host_log(
        io,
        HostInfo::Console,
        format!("restored removed hooks: {restored} of {total}").as_bytes(),
    );
}

fn set_detected_codepage(session: &HostSession, codepage: u32, hp_address: u64) {
    session
        .lifecycle
        .set_detected_codepage(hp_address as usize, codepage);
}

fn host_log(io: &Arc<dyn PipeIo>, kind: HostInfo, message: &[u8]) {
    let truncated = &message[..message.len().min(MESSAGE_SIZE)];
    if let Some(out) = protocol::notify_text(kind, CP_UTF8, truncated) {
        io.write_log(&out);
    }
}

fn notify_engine_detected(io: &Arc<dyn PipeIo>, engine_name: &str) {
    if let Some(out) = protocol::notify_engine_detected(engine_name) {
        io.write_hook(&out);
    }
}

fn notify_hook_inserting(io: &Arc<dyn PipeIo>, address: usize, hookcode: &[u16]) {
    if let Some(out) = protocol::notify_hook_inserting(address as u64, hookcode) {
        io.write_hook(&out);
    }
}

fn notify_hook_removed(io: &Arc<dyn PipeIo>, address: usize) {
    if let Some(out) = protocol::notify_hook_removed(address as u64) {
        io.write_hook(&out);
    }
}

static SEND_ERROR_LATCHED: std::sync::LazyLock<Mutex<HashSet<usize>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashSet::new()));

fn note_hook_error_once(
    key: usize,
    address: usize,
    message: &[u8],
    latch: &Mutex<HashSet<usize>>,
    kind: HostInfo,
) -> bool {
    let first = latch.lock().expect("error latch poisoned").insert(key);
    if !first {
        return false;
    }

    if let Some(session) = live_session() {
        session.mark_known_unstable(address);
        if let Some(io) = session.current_io() {
            host_log(&io, kind, message);
        }
    }
    true
}

pub fn note_extraction_failure(address: usize, name: &str) -> bool {
    let mut line = tr(lang_key::SEND_ERROR);
    line.push(b' ');
    line.extend_from_slice(name.as_bytes());
    note_hook_error_once(
        address,
        address,
        &line,
        &SEND_ERROR_LATCHED,
        HostInfo::Warning,
    )
}

pub fn log_console(message: &[u8]) {
    if let Some(session) = live_session()
        && let Some(io) = session.current_io()
    {
        host_log(&io, HostInfo::Console, message);
    }
}

pub fn log_read_error(address: usize, name: &str) {
    let mut line = tr(lang_key::READ_ERROR);
    line.push(b' ');
    line.extend_from_slice(name.as_bytes());
    note_hook_error_once(
        address,
        address,
        &line,
        &SEND_ERROR_LATCHED,
        HostInfo::Warning,
    );
}

impl HostSession {
    fn mark_known_unstable(&self, address: usize) {
        self.lifecycle.mark_known_unstable(address);
    }
}

pub fn search_for_hooks(io: Arc<dyn PipeIo>, sp: SearchParam) {
    search::search_for_hooks(io, sp);
}

fn erase_jit_record(address: usize) {
    search::erase_jit_record(address);
}

#[cfg(windows)]
pub fn jit_addr_addr(em_addr: u32, jit_addr: usize, jittype: JitType) {
    search::jit_addr_addr(em_addr, jit_addr, jittype);
}

#[cfg(windows)]
pub fn jit_addr_clear() {
    search::jit_addr_clear();
}

#[cfg(windows)]
pub fn set_jit_search_bridge(bridge: Option<Arc<dyn crate::hookfind::JitSearchBridge>>) {
    search::set_jit_search_bridge(bridge);
}

#[cfg(all(windows, test))]
fn jit_hp_record_addresses() -> Vec<u64> {
    search::jit_hp_record_addresses()
}

pub fn search_for_text(session: &HostSession, io: &Arc<dyn PipeIo>, text: &[u16], codepage: i32) {
    let log = |message: &str| host_log(io, HostInfo::Console, message.as_bytes());
    let text = nul_terminated_u16(text);
    let codepage_bytes = if codepage != CP_UTF8 as i32 {
        wide_to_codepage(text, codepage as u32)
    } else {
        None
    };
    let plan = crate::hookfind::plan_text_search(text, codepage_bytes.as_deref());
    if !plan.enough {
        log("FIND_HOOK: text search: not enough text");
        return;
    }
    log(&format!(
        "FIND_HOOK: text search for '{}' (codepage {codepage})",
        String::from_utf16_lossy(text)
    ));

    let stack_probe = {
        let marker = 0u8;
        &raw const marker as usize
    };
    let generate = |pattern_bytes: &[u8], kind: HookType| -> usize {
        let Some(pattern) =
            BytePattern::from_bytes_mask(pattern_bytes, &vec![u8::MAX; pattern_bytes.len()]).ok()
        else {
            return 0;
        };
        let mut installed = 0usize;
        for address in search_readwrite_space(&pattern) {
            if !crate::hookfind::far_from_stack(address, stack_probe) {
                continue;
            }
            installed += 1;
            let mut hp = RawHookParam::new(address as u64);

            hp.hook_type = (kind | HookType::DIRECT_READ).bits();
            hp.codepage = codepage as u32;

            hp.name[..6].copy_from_slice(b"Search");
            new_hook(session, io, &hp);
        }
        installed
    };
    let utf8_hooks = generate(&plan.utf8, HookType::CODEC_UTF8);
    let codepage_hooks = if let Some(codepage_bytes) = &plan.codepage_bytes {
        generate(codepage_bytes, HookType::USING_STRING)
    } else {
        0
    };
    let wide_hooks = generate(&plan.wide, HookType::CODEC_UTF16);
    let total = utf8_hooks + codepage_hooks + wide_hooks;
    if total == 0 {
        log("FIND_HOOK: text search: nothing found");
    } else {
        log(&format!(
            "FIND_HOOK: text search: {total} matches, DIRECT_READ hooks installed"
        ));
    }
}

#[cfg(windows)]
fn wide_to_codepage(text: &[u16], codepage: u32) -> Option<Vec<u8>> {
    use crate::dyncodec::CodepageConverter;
    let units = &text[..text.len().min(crate::protocol::PATTERN_SIZE)];
    let bytes = embed::WinCodepageConverter.from_wide(codepage, units);
    if bytes.is_empty() { None } else { Some(bytes) }
}

#[cfg(windows)]
fn search_readwrite_space(pattern: &BytePattern) -> Vec<usize> {
    use windows_sys::Win32::System::{
        Memory::{MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_READWRITE, VirtualQuery},
        SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO},
    };

    let mut system_info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetNativeSystemInfo(&raw mut system_info) };
    let max_app = system_info.lpMaximumApplicationAddress as usize;
    let mut found = Vec::new();
    let mut probe: usize = 0;
    while probe < max_app {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe {
            VirtualQuery(
                probe as *const _,
                &raw mut info,
                std::mem::size_of_val(&info),
            )
        } == 0
        {
            probe = probe.wrapping_add(0x1000);
            continue;
        }
        let region_base = info.BaseAddress as usize;
        let Some(region_end) = region_base.checked_add(info.RegionSize) else {
            break;
        };
        if region_end <= probe {
            break;
        }
        if info.State == MEM_COMMIT
            && info.Protect & PAGE_GUARD == 0
            && info.Protect >= PAGE_READWRITE
        {
            let region_stop = region_end.min(max_app);
            if let Ok(range) =
                crate::discovery::readable_range(region_base, region_stop - region_base)
            {
                for (piece_base, bytes) in range.read_pieces() {
                    for offset in pattern.scan(&bytes) {
                        if let Some(address) = piece_base.checked_add(offset) {
                            found.push(address);
                        }
                    }
                }
            }
        }
        probe = region_end;
    }
    found
}

fn normalize_found_module(hp: &mut RawHookParam) {
    if hp.jittype != JitType::PC
        || HookType::from_bits_truncate(hp.hook_type).contains(HookType::MODULE_OFFSET)
    {
        return;
    }
    let Some((name, base)) = SessionAddressResolver.module_of(hp.address as usize) else {
        return;
    };
    if name.is_empty() {
        return;
    }
    hp.hook_type |= HookType::MODULE_OFFSET.bits();
    hp.address = hp.address.wrapping_sub(base as u64);
    let units: Vec<u16> = name.encode_utf16().collect();
    let take = units.len().min(protocol::MAX_MODULE_SIZE - 1);
    hp.module[..take].copy_from_slice(&units[..take]);
    hp.module[take..].fill(0);
}

fn queryrelativeret(retaddr: usize) -> usize {
    use std::sync::LazyLock;
    static CACHE: LazyLock<RwLock<HashMap<usize, usize>>> =
        LazyLock::new(|| RwLock::new(HashMap::new()));
    if let Some(&relative) = CACHE.read().expect("retaddr cache poisoned").get(&retaddr) {
        return relative;
    }
    let relative = allocation_base_of(retaddr).map_or(retaddr, |base| retaddr.wrapping_sub(base));

    let mut map = CACHE.write().expect("retaddr cache poisoned");
    map.entry(retaddr).or_insert(relative);
    relative
}

fn allocation_base_of(address: usize) -> Option<usize> {
    use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQuery};
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let len = unsafe {
        VirtualQuery(
            address as *const _,
            &raw mut info,
            std::mem::size_of_val(&info),
        )
    };
    if len == 0 {
        None
    } else {
        Some(info.AllocationBase as usize)
    }
}

struct SessionAddressResolver;

impl AddressToModule for SessionAddressResolver {
    fn module_of(&self, address: usize) -> Option<(String, usize)> {
        let base = allocation_base_of(address)?;
        use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
        let mut buffer = [0u16; 4096];
        let len =
            unsafe { GetModuleFileNameW(base as _, buffer.as_mut_ptr(), buffer.len() as u32) };
        if len == 0 {
            None
        } else {
            let path = String::from_utf16_lossy(&buffer[..len as usize]);
            let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
            Some((name, base))
        }
    }
}

#[cfg(windows)]
pub fn connect_and_run(session: Arc<HostSession>, detaching: &std::sync::atomic::AtomicBool) {
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::{PIPE_READMODE_MESSAGE, SetNamedPipeHandleState};
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

    const EVENT_POLL_MS: u32 = 500;

    register_live_session(&session);

    let event_name = pipe_object_name(PIPE_AVAILABLE_EVENT, session.process_id());
    let available_event = unsafe { CreateEventW(std::ptr::null(), 0, 0, event_name.as_ptr()) };
    if available_event.is_null() {
        crate::dllmain::debug_log(
            "파이프 준비 이벤트를 열지 못했다 - 이벤트 없이 폴링 재시도로 계속 진행",
        );
    } else {
        crate::dllmain::debug_log(&format!(
            "{PIPE_AVAILABLE_EVENT}{} 이벤트 핸들 확보 (세션 동안 재사용)",
            session.process_id()
        ));
    }

    let mut was_open_failing = false;

    while !detaching.load(Ordering::Relaxed) {
        if !available_event.is_null() {
            let wait_result = unsafe { WaitForSingleObject(available_event, EVENT_POLL_MS) };
            if wait_result == WAIT_OBJECT_0 {
                crate::dllmain::debug_log("파이프 준비 이벤트 신호 수신");
            }
        } else {
            std::thread::sleep(std::time::Duration::from_millis(EVENT_POLL_MS as u64));
        }

        if detaching.load(Ordering::Relaxed) {
            break;
        }
        let host_name = pipe_object_name(HOST_PIPE, session.process_id());
        let hook_name = pipe_object_name(HOOK_PIPE, session.process_id());
        let host_pipe = unsafe {
            CreateFileW(
                host_name.as_ptr(),
                GENERIC_READ | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        let hook_pipe = unsafe {
            CreateFileW(
                hook_name.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if host_pipe == INVALID_HANDLE_VALUE || hook_pipe == INVALID_HANDLE_VALUE {
            if !was_open_failing {
                crate::dllmain::debug_log(&format!(
                    "파이프 열기 실패 (host={}, hook={}) - {EVENT_POLL_MS}ms 간격으로 재시도",
                    host_pipe != INVALID_HANDLE_VALUE,
                    hook_pipe != INVALID_HANDLE_VALUE
                ));
                was_open_failing = true;
            }
            if host_pipe != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(host_pipe) };
            }
            if hook_pipe != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(hook_pipe) };
            }
            continue;
        }
        if was_open_failing {
            crate::dllmain::debug_log("재시도 끝에 양쪽 파이프 열기 성공");
            was_open_failing = false;
        } else {
            crate::dllmain::debug_log("양쪽 파이프 열기 성공");
        }
        let mode = PIPE_READMODE_MESSAGE;
        unsafe {
            SetNamedPipeHandleState(
                host_pipe,
                &raw const mode,
                std::ptr::null(),
                std::ptr::null(),
            )
        };

        let io = match WinPipeIo::from_handles(host_pipe, hook_pipe) {
            Ok(io) => Arc::new(io),
            Err(error) => {
                crate::dllmain::debug_log(&format!("pipe writer thread did not start: {error}"));
                continue;
            }
        };
        session.run(io.clone());

        session.detach_io();
        io.shutdown(PIPE_DRAIN_TIMEOUT);
        drop(io);

        if detaching.load(Ordering::Relaxed) || crate::dllmain::DONT_DETACH.load(Ordering::SeqCst) {
            continue;
        }

        session.clear_all();
        crate::hijackfuns::remove_windows_font_functions();
        crate::install::shutdown_dynamic_install_worker();

        if nothing_runs_in_module() {
            if !available_event.is_null() {
                unsafe { CloseHandle(available_event) };
            }
            if !crate::dllmain::self_unload() {
                crate::backend::gate::open_callbacks();
            }
            return;
        }
        crate::dllmain::debug_log(
            "훅이나 스레드가 남아 DLL을 내리지 않는다 - 다음 호스트를 기다린다",
        );
    }
    if !available_event.is_null() {
        unsafe { CloseHandle(available_event) };
    }
}

#[cfg(windows)]
fn nothing_runs_in_module() -> bool {
    use crate::backend::gate;

    let nothing_stays = |timeout| {
        crate::backend::inline::InlineHook::release_stranded().is_ok()
            && crate::residency::settle(timeout)
            && crate::backend::inline::no_inline_hooks()
            && crate::backend::veh::no_veh_handler()
    };
    if !nothing_stays(RESIDENT_THREAD_TIMEOUT) || !gate::close_callbacks(RESIDENT_THREAD_TIMEOUT) {
        return false;
    }
    let ended = nothing_stays(std::time::Duration::ZERO);
    if !ended {
        gate::open_callbacks();
    }
    ended
}

#[cfg(windows)]
fn pipe_object_name(prefix: &str, pid: u32) -> Vec<u16> {
    format!("{prefix}{pid}").encode_utf16().chain([0]).collect()
}

#[cfg(test)]
#[path = "../tests/unit/host.rs"]
pub(crate) mod tests;
