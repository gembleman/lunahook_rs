use crate::context::{CpuContext, HookContext};
use crate::discovery::PageProtection;
use crate::hookfind::{CaptureState, JitAddressMap, JitSearchBridge, RecordStore, UnityRemap};
use crate::params::{JitType, RawHookParam};
use crate::sync::LockExt;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

#[cfg(windows)]
static PROBE_CAPTURE: std::sync::LazyLock<CaptureState> =
    std::sync::LazyLock::new(CaptureState::new);
#[cfg(windows)]
static PROBE_STORE: RwLock<Option<Arc<RecordStore>>> = RwLock::new(None);
#[cfg(windows)]
static PROBE_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
static PROBE_PADDING: AtomicI64 = AtomicI64::new(0);
#[cfg(windows)]
static PROBE_OUT_OF_RECORDS: AtomicBool = AtomicBool::new(false);
static DEFAULT_SEARCH_MAX_RECORDS: AtomicUsize = AtomicUsize::new(100_000);

#[cfg(windows)]
static JIT_ADDRESS_MAP: std::sync::LazyLock<Mutex<JitAddressMap>> =
    std::sync::LazyLock::new(|| Mutex::new(JitAddressMap::new()));
#[cfg(windows)]
static JIT_HP_RECORDS: std::sync::LazyLock<Mutex<Vec<RawHookParam>>> =
    std::sync::LazyLock::new(|| Mutex::new(Vec::new()));
#[cfg(windows)]
static UNITY_REMAP: std::sync::LazyLock<Mutex<UnityRemap>> =
    std::sync::LazyLock::new(|| Mutex::new(UnityRemap::new()));
#[cfg(windows)]
static JIT_SAFE_LEAVE: AtomicBool = AtomicBool::new(true);
#[cfg(windows)]
static JIT_VEH_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
#[cfg(windows)]
static JIT_VEH_HOOKS: std::sync::LazyLock<Mutex<Vec<crate::backend::veh::BreakpointHook>>> =
    std::sync::LazyLock::new(|| Mutex::new(Vec::new()));
#[cfg(windows)]
static JIT_SEARCH_BRIDGE: Mutex<Option<Arc<dyn JitSearchBridge>>> = Mutex::new(None);

#[cfg(windows)]
struct ActiveJitBridge {
    pub(crate) bridge: Arc<dyn JitSearchBridge>,
    pub(crate) csharp_jittype: JitType,
}

#[cfg(windows)]
static ACTIVE_JIT_BRIDGE: RwLock<Option<Arc<ActiveJitBridge>>> = RwLock::new(None);
#[cfg(windows)]
const RECORD_WRITER_TIMEOUT: Duration = Duration::from_secs(1);

static SEARCH_MUTEX: std::sync::LazyLock<Mutex<()>> = std::sync::LazyLock::new(|| Mutex::new(()));

#[derive(Debug)]
pub(crate) struct SearchSession {
    armed: bool,
}

impl SearchSession {
    pub(crate) fn new() -> Self {
        Self { armed: false }
    }

    #[cfg(windows)]
    pub(crate) fn start(&mut self, store: RecordStore, padding: i64) -> usize {
        self.armed = true;
        arm_probe(store, padding)
    }

    #[cfg(windows)]
    pub(crate) fn set_active(&self, active: bool) {
        PROBE_ACTIVE.store(active, Ordering::Release);
    }

    #[cfg(all(windows, test))]
    pub(crate) fn out_of_records(&self) -> bool {
        PROBE_OUT_OF_RECORDS.load(Ordering::Relaxed)
    }

    #[cfg(windows)]
    pub(crate) fn finish(&mut self) -> Option<RecordStore> {
        self.armed = false;
        sole_owner(take_store()?, RECORD_WRITER_TIMEOUT)
    }

    #[cfg(windows)]
    pub(crate) fn cleanup(&mut self) {
        self.armed = false;
        reset_capture();
        disarm_active_jit_bridge();
    }

    #[cfg(windows)]
    pub(crate) fn set_bridge(&self, bridge: Option<Arc<dyn JitSearchBridge>>) {
        set_jit_bridge_state(bridge);
    }

    #[cfg(windows)]
    pub(crate) fn bridge(&self) -> Option<Arc<dyn JitSearchBridge>> {
        jit_search_bridge()
    }
}

impl Drop for SearchSession {
    fn drop(&mut self) {
        if self.armed {
            self.set_active(false);
            let _ = take_store();
            self.cleanup();
        }
    }
}

pub(crate) fn lock_search() -> MutexGuard<'static, ()> {
    SEARCH_MUTEX.lock().expect("hook search mutex poisoned")
}

#[cfg(windows)]
fn active_probe_state() -> Option<(&'static CaptureState, Arc<RecordStore>)> {
    if !PROBE_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    let store = PROBE_STORE.read().expect("probe store poisoned").clone()?;
    Some((&PROBE_CAPTURE, store))
}

#[cfg(windows)]
fn sole_owner(mut store: Arc<RecordStore>, timeout: Duration) -> Option<RecordStore> {
    let deadline = Instant::now() + timeout;
    loop {
        store = match Arc::try_unwrap(store) {
            Ok(store) => return Some(store),
            Err(shared) => shared,
        };
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(windows)]
fn arm_probe(store: RecordStore, padding: i64) -> usize {
    let capacity = store.len();
    PROBE_ACTIVE.store(false, Ordering::Release);
    *PROBE_STORE.write().expect("probe store poisoned") = Some(Arc::new(store));
    PROBE_PADDING.store(padding, Ordering::Relaxed);
    PROBE_OUT_OF_RECORDS.store(false, Ordering::Relaxed);
    capacity
}

#[cfg(windows)]
fn take_store() -> Option<Arc<RecordStore>> {
    PROBE_ACTIVE.store(false, Ordering::Release);
    PROBE_STORE.write().expect("probe store poisoned").take()
}

#[cfg(windows)]
fn reset_capture() {
    PROBE_CAPTURE.reset_capture_caches();
}

#[cfg(windows)]
pub(crate) fn set_jit_bridge_state(bridge: Option<Arc<dyn JitSearchBridge>>) {
    *JIT_SEARCH_BRIDGE.lock().expect("jit bridge poisoned") = bridge;
}

#[cfg(windows)]
pub(crate) fn jit_search_bridge() -> Option<Arc<dyn JitSearchBridge>> {
    JIT_SEARCH_BRIDGE
        .lock()
        .expect("jit bridge poisoned")
        .clone()
}

#[cfg(windows)]
pub(crate) fn record_jit_hook(record: RawHookParam) {
    JIT_HP_RECORDS.lock_ignore_poison().push(record);
}

#[cfg(windows)]
pub(crate) fn jit_address_snapshot() -> Vec<crate::hookfind::JitAddressEntry> {
    JIT_ADDRESS_MAP.lock().expect("jit map poisoned").snapshot()
}

#[cfg(windows)]
fn arm_active_jit_bridge(bridge: Arc<dyn JitSearchBridge>, jittype: JitType) {
    *ACTIVE_JIT_BRIDGE
        .write()
        .expect("active jit bridge poisoned") = Some(Arc::new(ActiveJitBridge {
        bridge,
        csharp_jittype: jittype,
    }));
}

#[cfg(windows)]
fn active_jit_bridge() -> Option<Arc<ActiveJitBridge>> {
    ACTIVE_JIT_BRIDGE
        .read()
        .expect("active jit bridge poisoned")
        .clone()
}

#[cfg(windows)]
fn disarm_active_jit_bridge() {
    ACTIVE_JIT_BRIDGE
        .write()
        .expect("active jit bridge poisoned")
        .take();
}

use super::*;

#[cfg(windows)]
pub(crate) unsafe extern "C" fn probe_callback(context: *mut HookContext) {
    let context = unsafe { &*context };

    let address = unsafe { context.callback_target() };

    let Some(_dispatch) = crate::backend::inline::begin_dispatch(address) else {
        return;
    };
    let Some((capture, store)) = active_probe_state() else {
        return;
    };

    if store.available() <= 0 {
        return;
    }
    let padding = PROBE_PADDING.load(Ordering::Relaxed);
    let registers = register_slot_values(context);
    let stack = context.stack as isize;
    for index in -crate::hookfind::REGISTERS..crate::hookfind::SEND_SLOT_MAX {
        let str_ptr = if index < 0 {
            registers[(-index - 1) as usize]
        } else {
            let slot = stack.wrapping_add(index as isize * std::mem::size_of::<usize>() as isize);

            unsafe { (slot as *const usize).read_unaligned() }
        };
        do_send(
            index,
            address,
            str_ptr,
            0,
            crate::hookfind::RecordTarget::Pc,
            capture,
            &store,
        );
        if padding != 0 {
            do_send(
                index,
                address,
                str_ptr,
                padding,
                crate::hookfind::RecordTarget::Pc,
                capture,
                &store,
            );
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn register_slot_values(context: &HookContext) -> [usize; 16] {
    [
        context.eflags,
        context.rax,
        context.rbx,
        context.rcx,
        context.rdx,
        context.rsp.wrapping_sub(40),
        context.rbp,
        context.rsi,
        context.rdi,
        context.r8,
        context.r9,
        context.r10,
        context.r11,
        context.r12,
        context.r13,
        context.r14,
    ]
}

#[cfg(all(windows, target_arch = "x86"))]
fn register_slot_values(context: &HookContext) -> [usize; 8] {
    [
        context.eflags,
        context.eax,
        context.ecx,
        context.edx,
        context.ebx,
        context.esp.wrapping_sub(4),
        context.ebp,
        context.esi,
    ]
}

#[cfg(all(windows, not(any(target_arch = "x86", target_arch = "x86_64"))))]
fn register_slot_values(_context: &HookContext) -> [usize; 16] {
    [0; 16]
}

#[cfg(windows)]
pub(crate) fn do_send(
    index: i32,
    address: usize,
    str_ptr: usize,
    padding: i64,
    target: crate::hookfind::RecordTarget,
    capture: &crate::hookfind::CaptureState,
    store: &crate::hookfind::RecordStore,
) {
    let str_addr = str_ptr.wrapping_add(padding as usize);

    if store.contains(str_addr) {
        return;
    }

    if !capture.page_is_readable(str_addr, || {
        crate::discovery::readable_range(str_addr, 1).is_ok()
    }) || !capture.page_is_readable(
        str_addr.wrapping_add(crate::hookfind::MAX_STRING_SIZE),
        || {
            crate::discovery::readable_range(
                str_addr.wrapping_add(crate::hookfind::MAX_STRING_SIZE),
                1,
            )
            .is_ok()
        },
    ) {
        return;
    }

    let Some(slot) = read_validated(str_addr, crate::hookfind::MAX_STRING_SIZE) else {
        return;
    };
    let Ok(record) = crate::hookfind::analyze_slot(&slot, index, address, capture) else {
        return;
    };
    if matches!(
        crate::hookfind::fill_record(store, record, padding, target),
        crate::hookfind::RecordFill::OutOfRecords
    ) {
        PROBE_OUT_OF_RECORDS.store(true, Ordering::Relaxed);
    }
}

#[cfg(windows)]
fn read_validated(address: usize, len: usize) -> Option<Vec<u8>> {
    let range = crate::discovery::readable_range(address, len).ok()?;
    range.read().ok()
}

#[cfg(windows)]
fn module_from_name(name: &[u16]) -> Option<usize> {
    let name = nul_terminated_u16(name);
    if name.is_empty() {
        return None;
    }
    let mut wide = name.to_vec();
    wide.push(0);
    let handle =
        unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(wide.as_ptr()) };
    if handle.is_null() {
        None
    } else {
        Some(handle as usize)
    }
}

#[cfg(windows)]
fn module_limits_span(base: usize) -> Option<(usize, usize)> {
    crate::discovery::query_module_limits(base, 0x1000, PageProtection::Execute).ok()
}

#[cfg(windows)]
fn main_module_span() -> Option<(usize, usize)> {
    let base =
        unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null()) }
            as usize;
    crate::discovery::query_module_limits(base, 0, PageProtection::ReadOnly)
        .ok()
        .or_else(|| module_limits_span(base))
}

#[cfg(windows)]
fn own_dll_span() -> Option<(usize, usize)> {
    let name: Vec<u16> = "lunahook_rs.dll".encode_utf16().collect();
    module_limits_span(module_from_name(&name)?)
}

#[cfg(windows)]
fn live_pe_exports(module_base: usize) -> Vec<usize> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS, VirtualQuery,
    };

    const MAX_IMAGE_SIZE: usize = 1024 * 1024 * 1024;
    const IMAGE_READ_CHUNK: usize = 64 * 1024;
    let Some(dos) = read_validated(module_base, 0x40) else {
        return Vec::new();
    };
    if dos.get(..2) != Some(b"MZ") {
        return Vec::new();
    }
    let pe_offset = u32::from_le_bytes(dos[0x3c..0x40].try_into().unwrap()) as usize;
    let Some(nt_address) = module_base.checked_add(pe_offset) else {
        return Vec::new();
    };
    let Some(nt) = read_validated(nt_address, 24 + 60) else {
        return Vec::new();
    };
    if nt.get(..4) != Some(b"PE\0\0") {
        return Vec::new();
    }
    let optional_size = u16::from_le_bytes([nt[20], nt[21]]) as usize;
    if optional_size < 60 {
        return Vec::new();
    }
    let image_size = u32::from_le_bytes(nt[80..84].try_into().unwrap()) as usize;
    if image_size == 0 || image_size > MAX_IMAGE_SIZE {
        return Vec::new();
    }
    let Some(stop) = module_base.checked_add(image_size) else {
        return Vec::new();
    };
    let start = module_base;
    let mut image = vec![0u8; image_size];
    let mut cursor = start;
    while cursor < stop {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe {
            VirtualQuery(
                cursor as *const _,
                &raw mut info,
                std::mem::size_of_val(&info),
            )
        } == 0
        {
            break;
        }
        let region_end = (info.BaseAddress as usize).saturating_add(info.RegionSize);
        let region_stop = region_end.min(stop);
        if region_stop <= cursor {
            break;
        }
        let readable = info.State == MEM_COMMIT
            && info.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0
            && (info.Protect & 0xff) >= PageProtection::ReadOnly as u32;
        if readable {
            let mut piece = cursor;
            while piece < region_stop {
                let take = (region_stop - piece).min(IMAGE_READ_CHUNK - piece % IMAGE_READ_CHUNK);
                if let Some(bytes) = crate::engine::safe_read::bytes(piece, take) {
                    image[piece - start..piece - start + take].copy_from_slice(&bytes);
                }
                piece += take;
            }
        }
        cursor = region_stop;
    }
    crate::hookfind::pe_exports(&image, start)
}

#[cfg(windows)]
fn read_shared_mem_view(sp: &SearchParam) -> Option<Vec<u16>> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Memory::{
        FILE_MAP_READ, FILE_MAP_WRITE, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile,
    };
    let name = nul_terminated_u16(&sp.share_mem_name);
    if name.is_empty() {
        return None;
    }
    let mut name_wide = name.to_vec();
    name_wide.push(0);
    let handle = unsafe { OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, 0, name_wide.as_ptr()) };
    if handle.is_null() {
        return None;
    }
    let view = unsafe {
        MapViewOfFile(
            handle,
            FILE_MAP_READ | FILE_MAP_WRITE,
            0,
            0,
            sp.share_mem_size as usize,
        )
    };
    let view_base = view.Value as usize;
    if view_base == 0 {
        unsafe { CloseHandle(handle) };
        return None;
    }

    let mut units: Vec<u16> = Vec::new();
    let mut cursor = view_base;
    let limit = sp.share_mem_size as usize;
    let mut examined = 0usize;
    let mut nul_seen = false;
    while !nul_seen {
        if limit != 0 && examined >= limit {
            break;
        }
        let step = if limit == 0 {
            0x1000
        } else {
            (limit - examined).min(0x1000)
        };
        let Some(bytes) = read_validated(cursor, step) else {
            break;
        };
        debug_assert_eq!(bytes.len(), step, "validated reads return the full range");
        for pair in bytes.as_chunks::<2>().0 {
            examined = examined.saturating_add(2);
            if limit != 0 && examined > limit {
                break;
            }
            let unit = u16::from_le_bytes([pair[0], pair[1]]);
            if unit == 0 {
                nul_seen = true;
                break;
            }
            units.push(unit);
        }
        cursor = cursor.wrapping_add(step);
    }
    unsafe { UnmapViewOfFile(view) };
    unsafe { CloseHandle(handle) };
    Some(units)
}

#[cfg(windows)]
pub(crate) fn shared_mem_address_list(sp: &SearchParam, log: &dyn Fn(&str)) -> Vec<usize> {
    let Some(units) = read_shared_mem_view(sp) else {
        log("FIND_HOOK: search_method 3: cannot open or map the shared memory");
        return Vec::new();
    };
    let entries = crate::hookfind::parse_shared_memory_list(&units);
    let mut out = Vec::new();
    for entry in entries {
        let mut raw = RawHookParam::default();
        crate::hookfind::shared_mem_address_to_param(&mut raw, &entry);
        if let Some(address) = resolve_hook_address(&raw, &WinModuleResolver)
            && address != 0
        {
            out.push(address);
        }
    }
    log(&format!(
        "FIND_HOOK: search_method 3: shared-memory list yielded {} candidate addresses",
        out.len()
    ));
    out
}

#[cfg(windows)]
fn probe_pipeline(
    session: &SearchSession,
    addresses: &[usize],
    search_time: u32,
    callback: unsafe extern "C" fn(*mut HookContext),
    log: &dyn Fn(&str),
) -> usize {
    if let Err(error) = InlineHook::release_stranded() {
        log(&format!(
            "FIND_HOOK: hooks of an earlier search are still busy: {error}"
        ));
    }
    let mut hooks: Vec<InlineHook> = Vec::new();
    for &address in addresses {
        if let Ok(hook) = unsafe { InlineHook::prepare_with_context(address, callback) } {
            hooks.push(hook);
        }
    }
    log(&format!(
        "FIND_HOOK: prepared {} of {} candidates",
        hooks.len(),
        addresses.len()
    ));
    if let Err(error) = unsafe { InlineHook::enable_batch(&mut hooks) } {
        log(&format!(
            "FIND_HOOK: some candidates were not enabled: {error}"
        ));
    }
    hooks.retain(InlineHook::is_active);
    if hooks.is_empty() {
        return 0;
    }
    let installed = hooks.len();
    log(&format!("FIND_HOOK: probing {installed} candidates"));

    session.set_active(true);
    std::thread::sleep(Duration::from_millis(u64::from(search_time)));
    session.set_active(false);
    log("FIND_HOOK: probe window closed, unpatching");

    if let Err(error) = unsafe { InlineHook::disable_batch(&mut hooks) } {
        log(&format!("FIND_HOOK: batch disable failed: {error}"));
    } else {
        log("FIND_HOOK: batch disable done");
    }

    std::thread::sleep(Duration::from_millis(1000));
    let still_active = hooks.iter().filter(|hook| hook.is_active()).count();
    let warned = hooks.iter().filter(|hook| hook.warning().is_some()).count();
    log(&format!(
        "FIND_HOOK: releasing {} hooks ({still_active} still active, {warned} warned)",
        hooks.len()
    ));
    match InlineHook::release_batch(hooks) {
        Ok(()) => log("FIND_HOOK: hooks released"),
        Err(error) => log(&format!(
            "FIND_HOOK: some hooks stay until the next release: {error}"
        )),
    }
    installed
}

static LIVE_SESSION: Mutex<Option<std::sync::Weak<HostSession>>> = Mutex::new(None);

pub(crate) fn register_live_session(session: &Arc<HostSession>) {
    *LIVE_SESSION.lock().expect("live session poisoned") = Some(Arc::downgrade(session));
}

pub(crate) fn live_session() -> Option<Arc<HostSession>> {
    LIVE_SESSION
        .lock()
        .expect("live session poisoned")
        .as_ref()
        .and_then(std::sync::Weak::upgrade)
}

#[cfg(windows)]
type DelayInsertEntry = (String, Box<RawHookParam>);
#[cfg(windows)]
static DELAY_INSERT_HOOK: std::sync::LazyLock<Mutex<HashMap<u32, DelayInsertEntry>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(all(windows, test))]
pub(crate) fn delay_insert_snapshot() -> Vec<(u32, String)> {
    DELAY_INSERT_HOOK
        .lock()
        .expect("delayinsert map poisoned")
        .iter()
        .map(|(&em, (name, _))| (em, name.clone()))
        .collect()
}

#[cfg(windows)]
pub(crate) fn queue_delay_insert(io: &Arc<dyn PipeIo>, hp: RawHookParam) {
    let name = raw_name_string(&hp);
    let emu_addr = hp.emu_addr;
    DELAY_INSERT_HOOK
        .lock()
        .expect("delayinsert map poisoned")
        .insert(emu_addr, (name.clone(), Box::new(hp)));
    let mut line = tr(lang_key::INSERTING_HOOK);
    line.push(b' ');
    line.extend_from_slice(name.as_bytes());
    line.extend_from_slice(format!(" @ emu {emu_addr:#x}").as_bytes());
    host_log(io, HostInfo::Console, &line);
}

#[cfg(all(windows, test))]
pub(crate) fn clear_delay_insert() {
    DELAY_INSERT_HOOK
        .lock()
        .expect("delayinsert map poisoned")
        .clear();
}

pub(crate) fn erase_jit_record(address: usize) {
    JIT_HP_RECORDS
        .lock_ignore_poison()
        .retain(|record| record.address != address as u64);
}

#[cfg(all(windows, test))]
pub(crate) fn jit_hp_record_addresses() -> Vec<u64> {
    JIT_HP_RECORDS
        .lock()
        .expect("jit hp records poisoned")
        .iter()
        .map(|record| record.address)
        .collect()
}

#[cfg(windows)]
pub fn jit_addr_addr(em_addr: u32, jit_addr: usize, jittype: crate::params::JitType) {
    JIT_ADDRESS_MAP
        .lock()
        .expect("jit map poisoned")
        .insert(em_addr, jit_addr, jittype);

    let queued = DELAY_INSERT_HOOK
        .lock()
        .expect("delayinsert map poisoned")
        .remove(&em_addr);
    if let Some((name, hp)) = queued {
        if let Some(session) = live_session() {
            let mut hp = *hp;
            set_raw_name(&mut hp, name.clone());
            if let Some(io) = session.current_io() {
                attempt_install(&session, &io, hp, false);
                return;
            }
        }

        DELAY_INSERT_HOOK
            .lock()
            .expect("delayinsert map poisoned")
            .insert(em_addr, (name, hp));
    }
}

#[cfg(windows)]
pub fn jit_addr_clear() {
    JIT_ADDRESS_MAP.lock().expect("jit map poisoned").clear();
    JIT_HP_RECORDS
        .lock()
        .expect("jit hp records poisoned")
        .clear();
}

#[cfg(windows)]
struct JitVehDispatchGuard;

#[cfg(windows)]
impl JitVehDispatchGuard {
    fn enter() -> Self {
        JIT_VEH_INFLIGHT.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

#[cfg(windows)]
impl Drop for JitVehDispatchGuard {
    fn drop(&mut self) {
        JIT_VEH_INFLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(windows)]
pub fn set_jit_search_bridge(bridge: Option<std::sync::Arc<dyn crate::hookfind::JitSearchBridge>>) {
    SearchSession::new().set_bridge(bridge);
}

#[cfg(windows)]
fn jit_veh_capture(
    context: &CpuContext,
    entry: crate::hookfind::JitAddressEntry,
    bridge: &dyn crate::hookfind::JitSearchBridge,
    last_probe_ms: &AtomicU64,
    padding: i64,
) {
    let _dispatch = JitVehDispatchGuard::enter();
    if JIT_SAFE_LEAVE.load(Ordering::Acquire) {
        return;
    }
    let address = context.instruction_pointer();
    let now = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
    let last = last_probe_ms.load(Ordering::Relaxed);
    if now.wrapping_sub(last) < 100 {
        return;
    }
    last_probe_ms.store(now, Ordering::Relaxed);
    let jittype = entry.jittype;
    let em_addr = entry.em_addr;
    let Some((capture, store)) = active_probe_state() else {
        return;
    };
    if store.available() <= 0 {
        return;
    }
    for slot in 0..crate::hookfind::JIT_SLOTS {
        let Some(str_ptr) = bridge.emu_arg(context, em_addr, jittype, slot) else {
            continue;
        };
        do_send(
            slot,
            address,
            str_ptr,
            0,
            crate::hookfind::RecordTarget::Jit { jittype, em_addr },
            capture,
            &store,
        );
        if padding != 0 {
            do_send(
                slot,
                address,
                str_ptr,
                padding,
                crate::hookfind::RecordTarget::Jit { jittype, em_addr },
                capture,
                &store,
            );
        }
    }
}

#[cfg(windows)]
unsafe extern "C" fn csharp_probe_callback(context: *mut HookContext) {
    let context = unsafe { &*context };
    let address = unsafe { context.callback_target() };

    let Some(_dispatch) = crate::backend::inline::begin_dispatch(address) else {
        return;
    };
    let Some(active) = active_jit_bridge() else {
        return;
    };
    let Some((capture, store)) = active_probe_state() else {
        return;
    };
    if store.available() <= 0 {
        return;
    }
    crate::hookfind::send_csharp_string(
        |slot| active.bridge.solve_mono_string(context, slot),
        |slot, bytes| {
            let Ok(record) = crate::hookfind::analyze_slot(bytes, slot, address, capture) else {
                return;
            };
            if matches!(
                crate::hookfind::fill_record(
                    &store,
                    record,
                    0,
                    crate::hookfind::RecordTarget::CsString {
                        jittype: active.csharp_jittype,
                    },
                ),
                crate::hookfind::RecordFill::OutOfRecords
            ) {
                PROBE_OUT_OF_RECORDS.store(true, Ordering::Relaxed);
            }
        },
    );
}

#[cfg(windows)]
fn dump_jit_addr_map(lines: &[String]) -> std::io::Result<()> {
    use std::io::Write;
    let file = std::fs::File::create("JIT_ADDR_MAP_DUMP.txt")?;
    let mut writer = std::io::BufWriter::new(file);
    for line in lines {
        writeln!(writer, "{line}")?;
    }
    Ok(())
}

#[cfg(windows)]
fn jit_search_pipeline(
    session: &SearchSession,
    bridge: Arc<dyn crate::hookfind::JitSearchBridge>,
    sp: &SearchParam,
    runtime: &crate::hookfind::SearchRuntime,
    log: &dyn Fn(&str),
) -> bool {
    match bridge.jit_type() {
        crate::params::JitType::UNITY => {
            let methods = bridge.loop_all_methods(None);
            match crate::hookfind::plan_unity_search(
                runtime.search_time_ms,
                sp.max_address,
                &methods,
            ) {
                crate::hookfind::UnitySearchPlan::Dump(lines) => {
                    if let Err(error) = dump_jit_addr_map(&lines) {
                        log(&format!("FIND_HOOK: JIT dump failed: {error}"));
                    }
                    false
                }
                crate::hookfind::UnitySearchPlan::Il2CppInline(addresses) => {
                    arm_active_jit_bridge(bridge.clone(), JitType::PC);
                    probe_pipeline(
                        session,
                        &addresses,
                        runtime.search_time_ms,
                        csharp_probe_callback,
                        log,
                    );
                    disarm_active_jit_bridge();
                    true
                }
                crate::hookfind::UnitySearchPlan::MonoInline(pairs) => {
                    let mut remap = UNITY_REMAP.lock().expect("unity remap poisoned");
                    let addresses: Vec<usize> = pairs
                        .iter()
                        .map(|(addr, func)| {
                            remap.insert(
                                *addr,
                                func.bytes()
                                    .take(crate::protocol::MAX_MODULE_SIZE - 1)
                                    .collect(),
                            );
                            *addr
                        })
                        .collect();
                    drop(remap);
                    arm_active_jit_bridge(bridge.clone(), JitType::UNITY);
                    probe_pipeline(
                        session,
                        &addresses,
                        runtime.search_time_ms,
                        csharp_probe_callback,
                        log,
                    );
                    disarm_active_jit_bridge();
                    true
                }
            }
        }
        other => {
            let map = JIT_ADDRESS_MAP.lock().expect("jit map poisoned").snapshot();
            let min_em = map.iter().map(|e| e.em_addr).min().unwrap_or(u32::MAX);
            let max_em = map.iter().map(|e| e.em_addr).max().unwrap_or(0);
            log(&format!(
                "FIND_HOOK: jit map {} entries, guest range {min_em:#x}..{max_em:#x}",
                map.len()
            ));
            match crate::hookfind::plan_emulator_search(
                other,
                runtime.search_time_ms,
                sp.min_address,
                sp.max_address,
                &map,
                bridge.rpcs3_addr_map_lines(),
            ) {
                crate::hookfind::EmulatorSearchPlan::Dump(lines) => {
                    if let Err(error) = dump_jit_addr_map(&lines) {
                        log(&format!("FIND_HOOK: JIT dump failed: {error}"));
                    }
                    false
                }
                crate::hookfind::EmulatorSearchPlan::Empty(total) => {
                    log(&format!(
                        "FIND_HOOK: no jit address inside the search range ({total} mapped)"
                    ));
                    false
                }
                crate::hookfind::EmulatorSearchPlan::Veh(entries) => {
                    jit_veh_pipeline(
                        session,
                        &entries,
                        bridge,
                        runtime.padding,
                        runtime.search_time_ms,
                        log,
                    );
                    true
                }
            }
        }
    }
}

#[cfg(windows)]
fn jit_veh_pipeline(
    session: &SearchSession,
    entries: &[crate::hookfind::JitAddressEntry],
    bridge: Arc<dyn crate::hookfind::JitSearchBridge>,
    padding: i64,
    search_time_ms: u32,
    log: &dyn Fn(&str),
) {
    JIT_SAFE_LEAVE.store(false, Ordering::Release);
    let mut installed = 0usize;
    for entry in entries {
        let entry = *entry;
        let bridge = bridge.clone();
        let last_probe_ms = Arc::new(AtomicU64::new(0));
        let callback_last_probe_ms = last_probe_ms.clone();
        let callback: crate::backend::veh::BreakpointCallback =
            std::sync::Arc::new(move |context: &mut CpuContext| {
                jit_veh_capture(context, entry, &*bridge, &callback_last_probe_ms, padding);
            });
        if let Ok(hook) = crate::backend::veh::BreakpointHook::install(entry.jit_addr, callback) {
            JIT_VEH_HOOKS
                .lock()
                .expect("jit veh hooks poisoned")
                .push(hook);
            installed += 1;
        }
    }
    log(&format!(
        "FIND_HOOK: {} of {} jit breakpoints armed",
        installed,
        entries.len()
    ));
    session.set_active(true);
    std::thread::sleep(Duration::from_millis(u64::from(search_time_ms)));
    session.set_active(false);
    JIT_SAFE_LEAVE.store(true, Ordering::Release);
    while JIT_VEH_INFLIGHT.load(Ordering::Acquire) != 0 {
        std::thread::yield_now();
    }
}

#[cfg(windows)]
pub fn search_for_hooks(io: Arc<dyn PipeIo>, sp: SearchParam) {
    let _search_guard = lock_search();
    let mut search_session = SearchSession::new();
    let log = |message: &str| host_log(&io, HostInfo::Console, message.as_bytes());
    log("FIND_HOOK: search started");

    let mut defaults = crate::hookfind::DefaultScan::for_current_arch();
    defaults.max_records = DEFAULT_SEARCH_MAX_RECORDS.load(Ordering::Relaxed);
    let main_span = main_module_span();
    if let Some((min_address, max_address)) = main_span {
        defaults.min_address = min_address;
        defaults.max_address = max_address;
    }
    let boundary = module_from_name(&sp.boundary_module);
    let boundary_span = boundary.and_then(module_limits_span).or(main_span);
    if boundary.is_none() && !nul_terminated_u16(&sp.boundary_module).is_empty() {
        log("FIND_HOOK: the requested boundary module is not loaded; clamping to the main module");
    }
    let runtime = crate::hookfind::resolve_runtime(&sp, &defaults, boundary_span);
    let plan = runtime.plan;
    log(&format!(
        "FIND_HOOK: scanning {:#x}..{:#x} (search_method {}, offset {}), {} ms, max {} records",
        plan.min_address,
        plan.max_address,
        sp.search_method,
        plan.offset,
        runtime.search_time_ms,
        runtime.max_records,
    ));

    let mut arm_store = |requested: usize| {
        let store = {
            let mut budget = requested.max(1);
            loop {
                match crate::hookfind::RecordStore::try_new(budget) {
                    Ok(store) => break store,
                    Err(_) => {
                        log(&format!(
                            "FIND_HOOK: cannot allocate {budget} records, halving"
                        ));
                        budget /= 2;
                    }
                }
            }
        };
        search_session.start(store, runtime.padding)
    };

    if sp.is_jit_hook != 0 {
        let _ = arm_store(runtime.max_records);
        let bridge = search_session.bridge();
        match bridge {
            Some(bridge) => {
                if jit_search_pipeline(&search_session, bridge, &sp, &runtime, &log) {
                    let reported = finish_hook_search(&mut search_session, &io, &runtime, &log);
                    log(&format!(
                        "FIND_HOOK: report complete, {reported} records reported"
                    ));
                    return;
                }
                return;
            }
            None => {
                log("FIND_HOOK: isjithook search needs a JIT bridge \
                     (set_jit_search_bridge): loop_all_methods for UNITY, \
                     the emu_arg extractors + jitaddraddr records for the \
                     emulators. The pure collectors and pipelines are ported");
                return;
            }
        }
    }

    let mut addresses: Vec<usize> = Vec::new();
    if !nul_terminated_u16(&sp.export_module).is_empty()
        && let Some(base) = module_from_name(&sp.export_module)
    {
        addresses = live_pe_exports(base);
    }
    if let Some(base) = boundary {
        let exports = live_pe_exports(base);
        crate::hookfind::merge_into(&mut addresses, &exports);
    }
    let mut scanned: Vec<usize> = Vec::new();
    match sp.search_method {
        0 if plan.length > 0 && plan.length <= crate::protocol::PATTERN_SIZE => {
            let mask = crate::hookfind::user_pattern_mask(&plan.pattern[..plan.length]);
            if let Some(pattern) =
                crate::discovery::BytePattern::from_bytes_mask(&plan.pattern[..plan.length], &mask)
                    .ok()
                && let Ok(matches) = crate::discovery::search_memory(
                    &pattern,
                    PageProtection::Execute,
                    plan.min_address,
                    plan.max_address,
                )
            {
                scanned.extend(
                    matches
                        .into_iter()
                        .map(|address| address.wrapping_add(plan.offset)),
                );
            }
        }
        1 => {
            scanned = crate::hookfind::prologue_scan_candidates(
                plan.min_address,
                plan.max_address,
                |address| crate::discovery::readable_range(address, 0x110).is_ok(),
                |address| {
                    read_validated(address, 4)
                        .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
                },
            );
        }
        2 => {
            for range in crate::discovery::executable_ranges(plan.min_address, plan.max_address) {
                for (base, code) in range.read_pieces() {
                    scanned.extend(crate::hookfind::e8_scan_candidates(
                        &code,
                        base,
                        plan.min_address,
                        plan.max_address,
                    ));
                }
            }
        }

        3 => scanned = shared_mem_address_list(&sp, &log),
        _ => {}
    }
    crate::hookfind::merge_into(&mut addresses, &scanned);

    let addresses = crate::hookfind::filter_addresses(addresses, own_dll_span(), &plan);
    log(&format!(
        "FIND_HOOK: {addresses_len} candidate addresses",
        addresses_len = addresses.len()
    ));

    let record_capacity = arm_store(runtime.max_records);
    probe_pipeline(
        &search_session,
        &addresses,
        runtime.search_time_ms,
        probe_callback,
        &log,
    );
    let reported = finish_hook_search(&mut search_session, &io, &runtime, &log);
    if PROBE_OUT_OF_RECORDS.load(Ordering::Relaxed) {
        DEFAULT_SEARCH_MAX_RECORDS.store(record_capacity.saturating_mul(2), Ordering::Relaxed);
        log(&tr_out_of_records());
    }
    log(&format!(
        "FIND_HOOK: report complete, {reported} records reported"
    ));
}

fn tr_out_of_records() -> String {
    String::from_utf8_lossy(&tr(lang_key::OUT_OF_RECORDS_RETRY)).into_owned()
}

#[cfg(windows)]
fn finish_hook_search(
    search_session: &mut SearchSession,
    io: &Arc<dyn PipeIo>,
    runtime: &crate::hookfind::SearchRuntime,
    log: &dyn Fn(&str),
) -> usize {
    let Some(store) = search_session.finish() else {
        log("FIND_HOOK: report skipped, no armed record store");
        return 0;
    };

    let claimed = store.len() as i64 - store.available();
    let remap = UNITY_REMAP.lock().expect("unity remap poisoned").clone();
    let found = crate::hookfind::report_records(&store, runtime.codepage, &remap);
    let reported = found.len();
    log(&format!(
        "FIND_HOOK: capture finished, {claimed} slots claimed, {reported} records queued"
    ));
    for (mut hp, text) in found {
        normalize_found_module(&mut hp);
        if let Some(out) = protocol::notify_hook_found(&hp, &text)
            && !io.write_waiting(&out)
        {
            break;
        }
    }
    search_session.cleanup();
    reported
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::hookfind::JitMethodSet;

    struct FixtureBridge;

    impl JitSearchBridge for FixtureBridge {
        fn jit_type(&self) -> JitType {
            JitType::PC
        }

        fn loop_all_methods(&self, _show: Option<&mut dyn FnMut(&str)>) -> JitMethodSet {
            JitMethodSet::Il2Cpp(Vec::new())
        }

        fn emu_arg(
            &self,
            _context: &CpuContext,
            _em_addr: u32,
            _jittype: JitType,
            _slot: i32,
        ) -> Option<usize> {
            None
        }

        fn solve_mono_string(&self, _context: &HookContext, _slot: i32) -> Option<Vec<u8>> {
            None
        }

        fn rpcs3_addr_map_lines(&self) -> Vec<String> {
            Vec::new()
        }
    }

    struct LiveBridge;

    impl JitSearchBridge for LiveBridge {
        fn jit_type(&self) -> JitType {
            JitType::UNITY
        }

        fn loop_all_methods(&self, _show: Option<&mut dyn FnMut(&str)>) -> JitMethodSet {
            JitMethodSet::Mono(Vec::new())
        }

        fn emu_arg(
            &self,
            _context: &CpuContext,
            _em_addr: u32,
            _jittype: JitType,
            _slot: i32,
        ) -> Option<usize> {
            None
        }

        fn solve_mono_string(&self, _context: &HookContext, _slot: i32) -> Option<Vec<u8>> {
            None
        }

        fn rpcs3_addr_map_lines(&self) -> Vec<String> {
            Vec::new()
        }
    }

    #[test]
    fn session_arms_events_and_finishes_without_pipe_state() {
        let _guard = lock_search();
        let mut session = SearchSession::new();
        let _ = session.finish();
        let capacity = session.start(RecordStore::new(4), 8);
        assert_eq!(capacity, 4);
        assert!(active_probe_state().is_none());
        session.set_active(true);
        assert!(active_probe_state().is_some());
        assert!(!PROBE_OUT_OF_RECORDS.load(Ordering::Relaxed));
        session.set_active(false);
        assert!(active_probe_state().is_none());
        assert!(session.finish().is_some());
        session.cleanup();
    }

    #[test]
    fn session_accepts_fixture_and_live_bridge_adapters() {
        let _guard = lock_search();
        let session = SearchSession::new();
        session.set_bridge(Some(Arc::new(FixtureBridge)));
        assert_eq!(
            session.bridge().expect("fixture bridge").jit_type(),
            JitType::PC
        );
        session.set_bridge(Some(Arc::new(LiveBridge)));
        assert_eq!(
            session.bridge().expect("live bridge").jit_type(),
            JitType::UNITY
        );
        session.set_bridge(None);
        assert!(session.bridge().is_none());
    }

    #[test]
    fn live_pe_exports_reads_a_loaded_system_module() {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

        let name = "kernel32.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let base = unsafe { GetModuleHandleW(name.as_ptr()) } as usize;
        assert_ne!(base, 0);

        let exports = live_pe_exports(base);
        let module = crate::discovery::loaded_module("kernel32.dll").expect("kernel32 module");
        let stop = module.base() + module.size();
        assert!(!exports.is_empty());
        assert!(
            exports
                .iter()
                .all(|&address| address >= module.base() && address < stop)
        );
    }
}
