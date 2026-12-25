use crate::FilterBuffer;
use crate::backend::inline::{ContextCallback, begin_dispatch};
use crate::backend::veh::BreakpointCallback;
use crate::context::{CpuContext, HookContext};
use crate::engine::config::SourceEncoding;
use crate::engine::config::{
    EmbedOp, ExtractionSource, HookCandidate, HookConfig, Indirection, Register,
};
use crate::engine::pipeline::{ExtractFailure, ExtractOutput, MemoryReader, extract};
use crate::engine::safe_write;
use crate::params::{FilterFun, HookParam, HookType, TextFun};
use crate::registry::{DirectReadHook, HookId, HookRegistry, PollWake};
use crate::sync::{LockExt, RwLockExt};
use crate::text::{SharedTextSink, TextContext, TextEmitter, TextEncoding, TextEvent};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};

pub(crate) struct InstalledState {
    identity: crate::text::HookIdentity,
    config: HookConfig,
    param: HookParam,
    emitter: TextEmitter,

    line_separator: Arc<[u16]>,
}

struct InstalledStateStore {
    entries: RwLock<HashMap<usize, Arc<InstalledState>>>,
}

type MultiByteToWideCharFn =
    unsafe extern "system" fn(u32, u32, *const u8, i32, *mut u16, i32) -> i32;

#[cfg(windows)]
static MULTI_BYTE_TO_WIDE_CHAR: std::sync::LazyLock<Option<usize>> =
    std::sync::LazyLock::new(|| {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        let module: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let handle = unsafe { GetModuleHandleW(module.as_ptr()) };
        if handle.is_null() {
            return None;
        }
        unsafe { GetProcAddress(handle, c"MultiByteToWideChar".as_ptr().cast()) }
            .map(|address| address as usize)
    });

#[cfg(windows)]
fn multi_byte_to_wide_char() -> MultiByteToWideCharFn {
    use windows_sys::Win32::Globalization::MultiByteToWideChar;

    if let Some(address) = *MULTI_BYTE_TO_WIDE_CHAR
        && let Some(trampoline) = crate::backend::inline::original_entry(address)
    {
        return unsafe { std::mem::transmute::<usize, MultiByteToWideCharFn>(trampoline) };
    }
    MultiByteToWideChar
}

#[cfg(not(windows))]
fn multi_byte_to_wide_char() -> MultiByteToWideCharFn {
    unreachable!("decode_ansi is windows-only")
}

pub(crate) fn decode_ansi(codepage: u32, bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    let convert = multi_byte_to_wide_char();
    let len: i32 = bytes.len().try_into().ok()?;
    let wide_len = unsafe { convert(codepage, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0) };
    if wide_len <= 0 {
        return None;
    }
    let mut wide = vec![0u16; wide_len as usize];
    let written = unsafe {
        convert(
            codepage,
            0,
            bytes.as_ptr(),
            len,
            wide.as_mut_ptr(),
            wide_len,
        )
    };
    if written <= 0 {
        return None;
    }
    wide.truncate(written as usize);
    String::from_utf16(&wide).ok()
}

impl InstalledStateStore {
    fn insert(&self, address: usize, state: Arc<InstalledState>) {
        self.entries.write_ignore_poison().insert(address, state);
    }

    fn remove(&self, address: usize) {
        self.entries.write_ignore_poison().remove(&address);
    }

    fn get(&self, address: usize) -> Option<Arc<InstalledState>> {
        self.entries.read_ignore_poison().get(&address).cloned()
    }
}

static INSTALLED: std::sync::LazyLock<InstalledStateStore> =
    std::sync::LazyLock::new(|| InstalledStateStore {
        entries: RwLock::new(HashMap::new()),
    });

fn bind_line_separator(
    mut param: HookParam,
    line_separator: Arc<[u16]>,
) -> (HookParam, Arc<[u16]>) {
    if !line_separator.is_empty() {
        let units: &[u16] = &line_separator;

        param.line_separator_units =
            unsafe { std::mem::transmute::<&[u16], &'static [u16]>(units) };
    }
    (param, line_separator)
}

thread_local! {
    static ACTIVE_GENERATION: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
    static DECODE_UNITS: std::cell::RefCell<Vec<u16>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TriggerRearmPolicy {
    Never,

    OnMiss,

    OnInstallFailure,

    OnMissOrInstallFailure,

    Always,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TriggerOutcome {
    Matched,

    Miss,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DynamicInstallReport {
    pub requested: usize,

    pub installed: usize,

    pub duplicate: usize,

    pub failed: usize,
}

const DYNAMIC_INSTALL_QUEUE_CAPACITY: usize = 8;

struct TriggerGenerationState {
    current: AtomicU64,
    gate: Mutex<()>,
}

static TRIGGER_GENERATION: LazyLock<TriggerGenerationState> =
    LazyLock::new(|| TriggerGenerationState {
        current: AtomicU64::new(1),
        gate: Mutex::new(()),
    });

struct GenerationScopeRestore(Option<u64>);

impl Drop for GenerationScopeRestore {
    fn drop(&mut self) {
        ACTIVE_GENERATION.with(|active| active.set(self.0));
    }
}

fn active_generation() -> Option<u64> {
    ACTIVE_GENERATION.with(std::cell::Cell::get)
}

pub(crate) fn current_trigger_generation() -> u64 {
    TRIGGER_GENERATION.current.load(Ordering::Acquire)
}

pub(crate) fn with_trigger_generation<R>(
    generation: u64,
    operation: impl FnOnce() -> R,
) -> Option<R> {
    if let Some(active) = active_generation() {
        if active != generation || current_trigger_generation() != generation {
            return None;
        }
        return Some(operation());
    }

    let _gate = TRIGGER_GENERATION.gate.lock_ignore_poison();
    if TRIGGER_GENERATION.current.load(Ordering::Acquire) != generation {
        return None;
    }
    let previous = ACTIVE_GENERATION.with(|active| active.replace(Some(generation)));
    let _restore = GenerationScopeRestore(previous);
    Some(operation())
}

pub(crate) fn invalidate_trigger_generation<R>(clear: impl FnOnce() -> R) -> R {
    let run = || {
        let generation = TRIGGER_GENERATION.current.fetch_add(1, Ordering::AcqRel) + 1;
        TRIGGER_FUNS.lock_ignore_poison().clear();
        TRIGGER_CANCELLATIONS.lock_ignore_poison().clear();
        TRIGGER_INFLIGHT.lock_ignore_poison().clear();
        let previous = ACTIVE_GENERATION.with(|active| active.replace(Some(generation)));
        let _restore = GenerationScopeRestore(previous);
        clear()
    };

    if active_generation().is_some() {
        run()
    } else {
        let _gate = TRIGGER_GENERATION.gate.lock_ignore_poison();
        run()
    }
}

pub(crate) fn advance_trigger_generation() {
    invalidate_trigger_generation(|| ());
}

type DynamicInstallCompletion = Arc<dyn Fn(&DynamicInstallReport) + Send + Sync + 'static>;

pub struct DynamicHookContext<'a> {
    trigger_address: usize,
    hook: &'a mut HookContext,
    candidates: Vec<HookCandidate>,
    install_completion: Option<DynamicInstallCompletion>,
    rearm_prevented: bool,
}

impl<'a> DynamicHookContext<'a> {
    const MAX_CANDIDATES: usize = 100;

    pub(crate) fn new(trigger_address: usize, hook: &'a mut HookContext) -> Self {
        Self {
            trigger_address,
            hook,
            candidates: Vec::new(),
            install_completion: None,
            rearm_prevented: false,
        }
    }

    pub fn trigger_address(&self) -> usize {
        self.trigger_address
    }

    #[cfg(test)]
    pub(crate) fn candidates(&self) -> &[HookCandidate] {
        &self.candidates
    }

    pub fn hook(&mut self) -> &mut HookContext {
        self.hook
    }

    pub fn install(&mut self, candidate: HookCandidate) {
        if self.candidates.len() < Self::MAX_CANDIDATES {
            self.candidates.push(candidate);
        }
    }

    pub fn on_install_success(
        &mut self,
        callback: impl Fn(&DynamicInstallReport) + Send + Sync + 'static,
    ) {
        self.install_completion = Some(Arc::new(callback));
    }

    pub fn prevent_rearm(&mut self) {
        self.rearm_prevented = true;
    }
}

pub type TriggerFun =
    Arc<dyn for<'a> Fn(&mut DynamicHookContext<'a>) -> TriggerOutcome + Send + Sync + 'static>;

#[derive(Clone)]
pub struct LiveTriggerRequest {
    pub module: &'static str,

    pub function: &'static str,

    rearm: TriggerRearmPolicy,
    trigger: TriggerFun,
}

impl LiveTriggerRequest {
    pub fn new(
        module: &'static str,
        function: &'static str,
        rearm: TriggerRearmPolicy,
        trigger: impl for<'a> Fn(&mut DynamicHookContext<'a>) -> TriggerOutcome + Send + Sync + 'static,
    ) -> Self {
        Self {
            module,
            function,
            rearm,
            trigger: Arc::new(trigger),
        }
    }

    pub fn arm(self, resolve: impl FnOnce(&str, &str) -> Option<usize>) -> bool {
        let Some(address) = resolve(self.module, self.function) else {
            return false;
        };
        let trigger = self.trigger;
        arm_trigger(
            address,
            self.rearm,
            move |context: &mut DynamicHookContext<'_>| trigger(context),
        );
        true
    }
}

#[derive(Clone)]
struct ArmedTrigger {
    fun: TriggerFun,
    rearm: TriggerRearmPolicy,
    generation: u64,
}

static TRIGGER_FUNS: LazyLock<Mutex<HashMap<usize, ArmedTrigger>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static TRIGGER_CANCELLATIONS: LazyLock<Mutex<HashSet<(u64, usize)>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

static TRIGGER_INFLIGHT: LazyLock<Mutex<HashSet<(u64, usize)>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

type DynamicInstaller =
    Box<dyn FnOnce(Vec<HookCandidate>) -> DynamicInstallReport + Send + 'static>;

struct DynamicInstallJob {
    address: usize,
    trigger: ArmedTrigger,
    generation: u64,
    outcome: TriggerOutcome,
    execution_failed: bool,
    candidate_count: usize,
    rearm_prevented: bool,
    candidates: Vec<HookCandidate>,
    installer: Option<DynamicInstaller>,
    completion: Option<DynamicInstallCompletion>,
}

enum DynamicInstallMessage {
    Install(DynamicInstallJob),
    Shutdown,
}

struct DynamicInstallQueue {
    sender: Mutex<Option<std::sync::mpsc::SyncSender<DynamicInstallMessage>>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl DynamicInstallQueue {
    fn new() -> Arc<Self> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(DYNAMIC_INSTALL_QUEUE_CAPACITY);
        let worker = std::thread::Builder::new()
            .name("lunahook dynamic install".to_string())
            .spawn(move || {
                while let Ok(message) = receiver.recv() {
                    match message {
                        DynamicInstallMessage::Install(job) => {
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                run_dynamic_install_job(job);
                            }));
                        }
                        DynamicInstallMessage::Shutdown => break,
                    }
                }
            })
            .ok();

        Arc::new(Self {
            sender: Mutex::new(Some(sender)),
            worker: Mutex::new(worker),
        })
    }

    fn try_enqueue(&self, job: DynamicInstallJob) -> Result<(), DynamicInstallJob> {
        let sender = self.sender.lock_ignore_poison().as_ref().cloned();
        let Some(sender) = sender else {
            return Err(job);
        };
        match sender.try_send(DynamicInstallMessage::Install(job)) {
            Ok(()) => Ok(()),
            Err(std::sync::mpsc::TrySendError::Full(DynamicInstallMessage::Install(job)))
            | Err(std::sync::mpsc::TrySendError::Disconnected(DynamicInstallMessage::Install(
                job,
            ))) => Err(job),
            Err(std::sync::mpsc::TrySendError::Full(DynamicInstallMessage::Shutdown))
            | Err(std::sync::mpsc::TrySendError::Disconnected(DynamicInstallMessage::Shutdown)) => {
                unreachable!("shutdown is never submitted through try_enqueue")
            }
        }
    }

    fn shutdown(&self) {
        let sender = self.sender.lock_ignore_poison().take();
        if let Some(sender) = sender {
            let _ = sender.send(DynamicInstallMessage::Shutdown);
        }

        let worker = self.worker.lock_ignore_poison().take();
        if let Some(worker) = worker
            && worker.thread().id() != std::thread::current().id()
        {
            let _ = worker.join();
        }
    }
}

impl Drop for DynamicInstallQueue {
    fn drop(&mut self) {
        self.shutdown();
    }
}

static DYNAMIC_INSTALL_QUEUE: LazyLock<Mutex<Option<Arc<DynamicInstallQueue>>>> =
    LazyLock::new(|| Mutex::new(None));

fn dynamic_install_queue() -> Arc<DynamicInstallQueue> {
    let mut queue = DYNAMIC_INSTALL_QUEUE.lock_ignore_poison();
    queue.get_or_insert_with(DynamicInstallQueue::new).clone()
}

pub(crate) fn start_dynamic_install_worker() {
    let _ = dynamic_install_queue();
}

pub(crate) fn shutdown_dynamic_install_worker() {
    let queue = DYNAMIC_INSTALL_QUEUE.lock_ignore_poison().take();
    if let Some(queue) = queue {
        queue.shutdown();
    }
}

fn with_trigger_map<R>(operation: impl FnOnce(u64, &mut HashMap<usize, ArmedTrigger>) -> R) -> R {
    let mut triggers = TRIGGER_FUNS.lock_ignore_poison();
    let generation = TRIGGER_GENERATION.current.load(Ordering::Acquire);
    operation(generation, &mut triggers)
}

pub fn arm_trigger(
    address: usize,
    rearm: TriggerRearmPolicy,
    trigger: impl for<'a> Fn(&mut DynamicHookContext<'a>) -> TriggerOutcome + Send + Sync + 'static,
) {
    with_trigger_map(|generation, triggers| {
        TRIGGER_CANCELLATIONS
            .lock_ignore_poison()
            .remove(&(generation, address));
        triggers.insert(
            address,
            ArmedTrigger {
                fun: Arc::new(trigger),
                rearm,
                generation,
            },
        );
    });
}

pub fn disarm_trigger(address: usize) -> bool {
    with_trigger_map(|generation, triggers| {
        let in_flight = TRIGGER_INFLIGHT
            .lock_ignore_poison()
            .contains(&(generation, address));
        if in_flight {
            TRIGGER_CANCELLATIONS
                .lock_ignore_poison()
                .insert((generation, address));
        }
        if triggers
            .get(&address)
            .is_some_and(|trigger| trigger.generation == generation)
        {
            triggers.remove(&address).is_some()
        } else {
            false
        }
    })
}

fn take_trigger(address: usize) -> Option<ArmedTrigger> {
    with_trigger_map(|generation, triggers| {
        if triggers
            .get(&address)
            .is_some_and(|trigger| trigger.generation == generation)
        {
            let trigger = triggers.remove(&address);
            if trigger.is_some() {
                TRIGGER_INFLIGHT
                    .lock_ignore_poison()
                    .insert((generation, address));
            }
            trigger
        } else {
            None
        }
    })
}

fn rearm_trigger(address: usize, trigger: ArmedTrigger) {
    with_trigger_map(|generation, triggers| {
        let cancelled = TRIGGER_CANCELLATIONS
            .lock_ignore_poison()
            .contains(&(generation, address));
        if trigger.generation == generation && !cancelled {
            triggers.entry(address).or_insert(trigger);
        }
    });
}

#[cfg(test)]
pub(crate) fn run_serial() -> std::sync::MutexGuard<'static, ()> {
    static RUN_LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    RUN_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
fn trigger_is_armed(address: usize) -> bool {
    let triggers = TRIGGER_FUNS.lock_ignore_poison();
    let generation = TRIGGER_GENERATION.current.load(Ordering::Acquire);
    triggers
        .get(&address)
        .is_some_and(|trigger| trigger.generation == generation)
}

fn should_rearm(
    trigger: &ArmedTrigger,
    outcome: TriggerOutcome,
    execution_failed: bool,
    candidate_count: usize,
    report: DynamicInstallReport,
) -> bool {
    match trigger.rearm {
        TriggerRearmPolicy::Never => false,
        TriggerRearmPolicy::OnMiss => {
            execution_failed || outcome == TriggerOutcome::Miss || candidate_count == 0
        }
        TriggerRearmPolicy::OnInstallFailure => execution_failed || report.failed != 0,
        TriggerRearmPolicy::OnMissOrInstallFailure => {
            execution_failed
                || outcome == TriggerOutcome::Miss
                || candidate_count == 0
                || report.failed != 0
        }
        TriggerRearmPolicy::Always => true,
    }
}

fn finish_dynamic_install_job(
    job: DynamicInstallJob,
    report: DynamicInstallReport,
    invoke_completion: bool,
    force_rearm: bool,
) {
    let generation = job.generation;
    let _ = with_trigger_generation(generation, || {
        finish_dynamic_install_job_inner(job, report, invoke_completion, force_rearm);
    });
}

fn finish_dynamic_install_job_inner(
    job: DynamicInstallJob,
    report: DynamicInstallReport,
    invoke_completion: bool,
    force_rearm: bool,
) {
    let DynamicInstallJob {
        address,
        trigger,
        outcome,
        execution_failed,
        candidate_count,
        rearm_prevented,
        completion,
        ..
    } = job;
    let trigger_generation = trigger.generation;
    let install_succeeded = report.installed != 0 || report.duplicate != 0;
    let completed = if invoke_completion && install_succeeded {
        completion.is_some_and(|completion| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| completion(&report))).is_ok()
        })
    } else {
        false
    };
    let queue_failure_rearm = force_rearm && trigger.rearm != TriggerRearmPolicy::Never;
    if !rearm_prevented
        && !completed
        && (queue_failure_rearm
            || should_rearm(&trigger, outcome, execution_failed, candidate_count, report))
    {
        rearm_trigger(address, trigger);
    }
    TRIGGER_INFLIGHT
        .lock_ignore_poison()
        .remove(&(trigger_generation, address));
}

fn finish_dynamic_install_job_without_wait(
    job: DynamicInstallJob,
    report: DynamicInstallReport,
    force_rearm: bool,
) {
    finish_dynamic_install_job_inner(job, report, false, force_rearm);
}

fn run_dynamic_install_job(job: DynamicInstallJob) {
    let mut job = job;
    let candidate_count = job.candidates.len();
    let candidates = std::mem::take(&mut job.candidates);
    let installer = job
        .installer
        .take()
        .expect("dynamic install worker job missing installer");
    let report = with_trigger_generation(job.generation, || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| installer(candidates))).unwrap_or(
            DynamicInstallReport {
                requested: candidate_count,
                failed: candidate_count,
                ..Default::default()
            },
        )
    });
    let Some(report) = report else {
        return;
    };
    finish_dynamic_install_job(job, report, true, false);
}

fn run_live_trigger<F>(address: usize, hook: &mut HookContext, installer: F)
where
    F: FnOnce(Vec<HookCandidate>) -> DynamicInstallReport + Send + 'static,
{
    let Some(trigger) = take_trigger(address) else {
        return;
    };

    let generation = trigger.generation;
    let mut context = DynamicHookContext::new(address, hook);
    let outcome =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (trigger.fun)(&mut context)));
    let execution_failed = outcome.is_err();
    let outcome = outcome.unwrap_or(TriggerOutcome::Miss);
    let candidate_count = context.candidates.len();
    let job = DynamicInstallJob {
        address,
        trigger,
        generation,
        outcome,
        execution_failed,
        candidate_count,
        rearm_prevented: context.rearm_prevented,
        candidates: context.candidates,
        installer: Some(Box::new(installer)),
        completion: context.install_completion.take(),
    };

    if execution_failed || candidate_count == 0 {
        finish_dynamic_install_job_without_wait(
            job,
            DynamicInstallReport {
                requested: candidate_count,
                failed: usize::from(execution_failed) * candidate_count,
                ..Default::default()
            },
            false,
        );
        return;
    }

    let queue = dynamic_install_queue();
    if let Err(job) = queue.try_enqueue(job) {
        finish_dynamic_install_job_without_wait(
            job,
            DynamicInstallReport {
                requested: candidate_count,
                failed: candidate_count,
                ..Default::default()
            },
            true,
        );
    }
}

pub unsafe fn install_candidate(
    registry: &mut HookRegistry,
    candidate: HookCandidate,
    sink: SharedTextSink,
) -> crate::backend::HookResult<HookId> {
    let line_separator = Arc::from(candidate.config.line_separator);
    unsafe { install_candidate_with_separator(registry, candidate, sink, line_separator) }
}

pub(crate) unsafe fn install_candidate_with_separator(
    registry: &mut HookRegistry,
    candidate: HookCandidate,
    sink: SharedTextSink,
    line_separator: Arc<[u16]>,
) -> crate::backend::HookResult<HookId> {
    unsafe { install_candidate_with_param(registry, candidate, None, sink, line_separator) }
}

pub(crate) unsafe fn install_candidate_with_param(
    registry: &mut HookRegistry,
    candidate: HookCandidate,
    param: Option<HookParam>,
    sink: SharedTextSink,
    line_separator: Arc<[u16]>,
) -> crate::backend::HookResult<HookId> {
    let param = match param {
        Some(param) => param,
        None => candidate
            .config
            .hook_param(candidate.address)
            .ok_or(crate::backend::HookError::InvalidAddress)?,
    };
    let (param, line_separator) = bind_line_separator(param, line_separator);
    let id = unsafe {
        registry.install_inline_with_context(candidate.address, callback as ContextCallback)?
    };
    let identity = param.name();
    let state = InstalledState {
        identity,
        config: candidate.config,
        emitter: TextEmitter::new(sink),
        param,
        line_separator,
    };
    INSTALLED.insert(candidate.address, Arc::new(state));
    Ok(id)
}

pub fn uninstall_candidate(address: usize) {
    disarm_trigger(address);
    INSTALLED.remove(address);
}

pub type ReaderFailure = Arc<dyn Fn(&PollWake) + Send + Sync>;

pub unsafe fn install_direct_read(
    registry: &mut HookRegistry,
    address: usize,
    config: HookConfig,
    param: HookParam,
    sink: SharedTextSink,
    on_fatal: Option<ReaderFailure>,
) -> crate::backend::HookResult<HookId> {
    let line_separator = Arc::from(config.line_separator);
    unsafe {
        install_direct_read_with_separator(
            registry,
            address,
            config,
            param,
            sink,
            on_fatal,
            line_separator,
        )
    }
}

pub(crate) unsafe fn install_direct_read_with_separator(
    registry: &mut HookRegistry,
    address: usize,
    config: HookConfig,
    param: HookParam,
    sink: SharedTextSink,
    on_fatal: Option<ReaderFailure>,
    line_separator: Arc<[u16]>,
) -> crate::backend::HookResult<HookId> {
    let (param, line_separator) = bind_line_separator(param, line_separator);
    let wake = Arc::new(PollWake::new());
    let thread = std::thread::Builder::new()
        .name("direct-read hook".to_string())
        .spawn({
            let wake = wake.clone();
            move || direct_read_loop(address, config, param, sink, wake, on_fatal, line_separator)
        })
        .map_err(|error| {
            crate::backend::HookError::ApiFailed(
                "CreateThread",
                error.raw_os_error().unwrap_or(0) as u32,
            )
        })?;
    registry.install_direct_read(DirectReadHook::new(address, wake, thread))
}

#[allow(unused_assignments)]
fn direct_read_loop(
    address: usize,
    config: HookConfig,
    param: HookParam,
    sink: SharedTextSink,
    wake: Arc<PollWake>,
    on_fatal: Option<ReaderFailure>,
    _line_separator: Arc<[u16]>,
) {
    let reader = ProcessMemoryReader;
    let identity = param.name();
    let emitter = TextEmitter::new(sink.clone());
    let mut last: Vec<u8> = Vec::new();

    let mut read_error_logged = false;
    loop {
        let poll = wake.wait_poll(std::time::Duration::from_millis(500));
        if wake.is_stopped() {
            break;
        }
        if !poll {
            continue;
        }

        if address == 0 {
            continue;
        }

        let unit = match config.extraction.encoding {
            SourceEncoding::Utf16 => 2,
            SourceEncoding::Utf32 => 4,
            SourceEncoding::Utf8 | SourceEncoding::Ansi { .. } => 1,
        };
        let Some(run) = read_run(&reader, address, crate::protocol::TEXT_BUFFER_SIZE, unit) else {
            if !read_error_logged {
                read_error_logged = true;
                crate::host::log_read_error(address, &identity.name);
                if let Some(on_fatal) = &on_fatal {
                    on_fatal(&wake);
                }
            }
            break;
        };

        if run.is_empty() || run == last {
            continue;
        }
        last = run.clone();
        if !wake.while_running(|| emit_direct(&config, &param, &emitter, &identity, run)) {
            break;
        }
    }
}

fn read_run(
    reader: &ProcessMemoryReader,
    address: usize,
    cap: usize,
    unit: usize,
) -> Option<Vec<u8>> {
    if address == 0 {
        return None;
    }
    let mut run = Vec::new();
    let mut cursor = address;
    while run.len() < cap {
        let take = (cap - run.len())
            .min(256)
            .min(crate::engine::safe_read::bytes_to_page_end(cursor));
        let chunk = reader.read(cursor, take)?;

        let scanned_whole_units = run.len() / unit * unit;
        run.extend_from_slice(&chunk);
        if let Some(index) = run[scanned_whole_units..]
            .chunks_exact(unit)
            .position(|unit_bytes| unit_bytes.iter().all(|&byte| byte == 0))
        {
            run.truncate(scanned_whole_units + index * unit);
            return Some(run);
        }
        cursor = cursor.wrapping_add(take);
    }
    Some(run)
}

fn safe_filter_fun(filter: FilterFun, buffer: &mut FilterBuffer, param: &HookParam) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        filter(buffer, param);
    }))
    .is_ok()
}

fn emit_direct(
    config: &HookConfig,
    param: &HookParam,
    emitter: &TextEmitter,
    identity: &crate::text::HookIdentity,
    run: Vec<u8>,
) {
    let mut buffer = FilterBuffer::from_bytes(&run);
    buffer.set_shiftjis(crate::stringutils::is_shiftjis_hook(param));
    crate::engine::pipeline::common_filter(&mut buffer, param);
    if let Some(filter) = param.filter_fun
        && !safe_filter_fun(filter, &mut buffer, param)
    {
        return;
    }
    if buffer.is_empty() {
        return;
    }
    let output = ExtractOutput {
        bytes: buffer.into_bytes(),
        split: None,
        retn: 0,
    };
    let text_context = TextContext {
        thread_id: None,
        instruction_pointer: param.address,
        stack_pointer: 0,
        retn: 0,
        split: None,
    };
    if let Some(event) = decode_event(identity.clone(), text_context, config, output) {
        let _ = emitter.emit(event);
    }
}

pub(crate) fn emit_utf16_for(address: usize, units: &[u16], split: Option<usize>) -> bool {
    let Some(state) = INSTALLED.get(address) else {
        return false;
    };
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut buffer = FilterBuffer::from_bytes(&bytes);
    crate::engine::pipeline::common_filter(&mut buffer, &state.param);
    if let Some(filter) = state.param.filter_fun
        && !safe_filter_fun(filter, &mut buffer, &state.param)
    {
        return false;
    }
    if buffer.is_empty() {
        return false;
    }
    let output = ExtractOutput {
        bytes: buffer.into_bytes(),
        split,
        retn: 0,
    };
    let text_context = TextContext {
        thread_id: None,
        instruction_pointer: state.param.address,
        stack_pointer: 0,
        retn: 0,
        split,
    };
    let Some(event) = decode_event(state.identity.clone(), text_context, &state.config, output)
    else {
        return false;
    };
    state.emitter.emit(event).is_ok()
}

unsafe extern "C" fn callback(context: *mut HookContext) {
    let context = unsafe { &mut *context };

    let target = unsafe { context.callback_target() };

    let Some(_guard) = begin_dispatch(target) else {
        return;
    };

    let state = INSTALLED.get(target);
    if let Some(state) = state {
        run_send_pipeline(&state, context);
    }
}

fn run_send_pipeline(state: &InstalledState, context: &mut HookContext) {
    let retaddr = unsafe { context.read_stack_slot(0) }.unwrap_or(0);

    let generation = current_trigger_generation();
    run_live_trigger(state.identity.address, context, move |candidates| {
        crate::host::install_trigger_candidates_at(generation, candidates)
    });

    if state
        .config
        .hook_type
        .intersects(HookType::HOOK_RETURN | HookType::HOOK_EMPTY)
    {
        if state.config.hook_type.contains(HookType::HOOK_EMPTY) {
            return;
        }
        crate::host::handle_hook_return(state.identity.address, retaddr);
        return;
    }

    crate::embed::take_embed_able_override();

    let reader = ProcessMemoryReader;

    let output = match extract(&state.config, &state.param, context, &reader) {
        Ok(output) => output,
        Err(ExtractFailure::ReadFault)
            if !state.config.hook_type.contains(HookType::KNOWN_UNSTABLE) =>
        {
            crate::host::note_extraction_failure(state.identity.address, &state.identity.name);
            return;
        }
        Err(ExtractFailure::ReadFault) | Err(ExtractFailure::NoText) => return,
    };

    let mut text_context = TextContext::from_hook_context(context, None, state.identity.address);
    text_context.retn = output.retn;
    text_context.split = output.split;
    if let Some(event) = decode_event(state.identity.clone(), text_context, &state.config, output) {
        let origin = event.raw_bytes.clone();
        if let Ok(Some(translated)) = state.emitter.emit_with_response(event) {
            apply_embed_response(state, context, &origin, &translated);
        }
    }
}

fn apply_embed_response(
    state: &InstalledState,
    context: &mut HookContext,
    origin: &[u8],
    translated: &[u8],
) {
    let flags = crate::embed::effective_embed_able_flags(
        state.config.hook_type,
        crate::embed::peek_embed_able_override(),
    );
    let embed_fun = state.config.embed_fun();
    if !flags.contains(HookType::EMBED_ABLE)
        || origin.is_empty()
        || !crate::embed::has_embed_write_back(
            flags,
            state.config.is_direct_read(),
            embed_fun.is_some(),
            state.config.extraction.padding,
        )
    {
        return;
    }

    let zeros = if flags.contains(HookType::CODEC_UTF16) {
        2
    } else if flags.contains(HookType::CODEC_UTF32) {
        4
    } else {
        1
    };

    if flags.contains(HookType::EMBED_AFTER_NEW) {
        if state.config.extraction.padding != 0 {
            return;
        }
        let Some(target) = embed_target(state, context) else {
            return;
        };
        let size_origin = origin.len();
        let mut translated = translated.to_vec();
        translated.truncate(crate::protocol::TEXT_BUFFER_SIZE.saturating_sub(zeros));
        let buffer = crate::embed::embed_after_new(&translated, size_origin, zeros);
        let address = leak_embed_buffer(buffer);
        if address != 0 {
            let _ = target.write_pointer(context, address);
        }
    } else if flags.contains(HookType::EMBED_AFTER_OVERWRITE) {
        let Some(target) = embed_target(state, context) else {
            return;
        };
        let mut buffer = vec![0u8; origin.len()];
        crate::embed::embed_after_overwrite(&mut buffer, translated, zeros);
        let _ = safe_write::bytes(target.data_address, &buffer);
    } else if let Some(embed_fun) = embed_fun
        && let Some(write) = embed_fun(&state.config, context, translated)
    {
        for op in write.ops {
            match op {
                EmbedOp::PointerToMemory {
                    slot_address,
                    buffer,
                } => {
                    let address = leak_embed_buffer(buffer);
                    if address != 0 {
                        let _ = safe_write::bytes(slot_address, &address.to_ne_bytes());
                    }
                }
                EmbedOp::PointerToRegister { register, buffer } => {
                    let address = leak_embed_buffer(buffer);
                    if address != 0 {
                        let _ = set_register(context, register, address);
                    }
                }
                EmbedOp::InPlace { address, bytes } => {
                    let _ = safe_write::bytes(address, &bytes);
                }
                EmbedOp::RegisterValue { register, value } => {
                    let _ = set_register(context, register, value);
                }
                EmbedOp::PointerToRegisterAt {
                    register,
                    buffer,
                    offset,
                } => {
                    let address = leak_embed_buffer(buffer);
                    if address != 0
                        && let Some(target) = address.checked_add(offset)
                    {
                        let _ = set_register(context, register, target);
                    }
                }
            }
        }
    }
}

struct EmbedTarget {
    pointer_slot: EmbedPointerSlot,
    data_address: usize,
}

enum EmbedPointerSlot {
    Register(Register),
    Memory(usize),
}

impl EmbedTarget {
    fn write_pointer(&self, context: &mut HookContext, address: usize) -> bool {
        match self.pointer_slot {
            EmbedPointerSlot::Register(register) => set_register(context, register, address),
            EmbedPointerSlot::Memory(slot) => safe_write::bytes(slot, &address.to_ne_bytes()),
        }
    }
}

fn embed_target(state: &InstalledState, context: &HookContext) -> Option<EmbedTarget> {
    let source_value = match state.config.extraction.source {
        ExtractionSource::Register(register) => {
            let value = register_value(context, register);
            if matches!(state.config.extraction.indirect, Indirection::Direct) {
                return Some(EmbedTarget {
                    pointer_slot: EmbedPointerSlot::Register(register),
                    data_address: value.checked_add(state.config.extraction.padding as usize)?,
                });
            }
            value
        }
        ExtractionSource::Stack(slot) => {
            let address = (context.stack as usize).checked_add(slot.byte_offset()?)?;
            let value = read_pointer(address)?;
            if matches!(state.config.extraction.indirect, Indirection::Direct) {
                return Some(EmbedTarget {
                    pointer_slot: EmbedPointerSlot::Memory(address),
                    data_address: value.checked_add(state.config.extraction.padding as usize)?,
                });
            }
            value
        }
        ExtractionSource::BaseOffset(offset) => {
            let address = (context.stack as usize).checked_add(usize::try_from(offset).ok()?)?;
            let value = read_pointer(address)?;
            if matches!(state.config.extraction.indirect, Indirection::Direct) {
                return Some(EmbedTarget {
                    pointer_slot: EmbedPointerSlot::Memory(address),
                    data_address: value.checked_add(state.config.extraction.padding as usize)?,
                });
            }
            value
        }
        ExtractionSource::DirectRead => return None,
    };

    let slot = match state.config.extraction.indirect {
        Indirection::Direct => unreachable!("direct targets return above"),
        Indirection::Indirect { index } => add_signed(source_value, index)?,
    };
    let data_address = read_pointer(slot)?;
    let data_address = data_address.checked_add(state.config.extraction.padding as usize)?;
    Some(EmbedTarget {
        pointer_slot: EmbedPointerSlot::Memory(slot),
        data_address,
    })
}

fn add_signed(value: usize, offset: i32) -> Option<usize> {
    if offset >= 0 {
        value.checked_add(offset as usize)
    } else {
        value.checked_sub(offset.unsigned_abs() as usize)
    }
}

fn read_pointer(address: usize) -> Option<usize> {
    ProcessMemoryReader.read_ptr(address)
}

fn leak_embed_buffer(buffer: Vec<u8>) -> usize {
    let leaked: &'static mut [u8] = Box::leak(buffer.into_boxed_slice());
    leaked.as_ptr() as usize
}

fn register_value(context: &HookContext, register: Register) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        match register {
            Register::R15 => context.r15,
            Register::R14 => context.r14,
            Register::R13 => context.r13,
            Register::R12 => context.r12,
            Register::R11 => context.r11,
            Register::R10 => context.r10,
            Register::R9 => context.r9,
            Register::R8 => context.r8,
            Register::Rdi => context.rdi,
            Register::Rsi => context.rsi,
            Register::Rbp => context.rbp,
            Register::Rsp => context.rsp,
            Register::Rdx => context.rdx,
            Register::Rcx => context.rcx,
            Register::Rbx => context.rbx,
            Register::Rax => context.rax,
            _ => 0,
        }
    }
    #[cfg(target_arch = "x86")]
    {
        match register {
            Register::Eax => context.eax,
            Register::Ecx => context.ecx,
            Register::Edx => context.edx,
            Register::Ebx => context.ebx,
            Register::Esp => context.esp,
            Register::Ebp => context.ebp,
            Register::Esi => context.esi,
            Register::Edi => context.edi,
            _ => 0,
        }
    }
}

pub(crate) fn set_register(context: &mut HookContext, register: Register, value: usize) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        match register {
            Register::R15 => context.r15 = value,
            Register::R14 => context.r14 = value,
            Register::R13 => context.r13 = value,
            Register::R12 => context.r12 = value,
            Register::R11 => context.r11 = value,
            Register::R10 => context.r10 = value,
            Register::R9 => context.r9 = value,
            Register::R8 => context.r8 = value,
            Register::Rdi => context.rdi = value,
            Register::Rsi => context.rsi = value,
            Register::Rbp => context.rbp = value,
            Register::Rsp => context.rsp = value,
            Register::Rdx => context.rdx = value,
            Register::Rcx => context.rcx = value,
            Register::Rbx => context.rbx = value,
            Register::Rax => context.rax = value,
            _ => return false,
        }
        true
    }
    #[cfg(target_arch = "x86")]
    {
        match register {
            Register::Eax => context.eax = value,
            Register::Ecx => context.ecx = value,
            Register::Edx => context.edx = value,
            Register::Ebx => context.ebx = value,
            Register::Esp => context.esp = value,
            Register::Ebp => context.ebp = value,
            Register::Esi => context.esi = value,
            Register::Edi => context.edi = value,
            _ => return false,
        }
        true
    }
}

pub(crate) fn breakpoint_send_callback(state: Arc<InstalledState>) -> BreakpointCallback {
    Arc::new(move |cpu: &mut CpuContext| {
        let mut context: HookContext = unsafe { std::mem::zeroed() };
        #[cfg(target_arch = "x86_64")]
        {
            context.r15 = cpu.r15;
            context.r14 = cpu.r14;
            context.r13 = cpu.r13;
            context.r12 = cpu.r12;
            context.r11 = cpu.r11;
            context.r10 = cpu.r10;
            context.r9 = cpu.r9;
            context.r8 = cpu.r8;
            context.rdi = cpu.rdi;
            context.rsi = cpu.rsi;
            context.rbp = cpu.rbp;
            context.rsp = cpu.rsp;
            context.rdx = cpu.rdx;
            context.rcx = cpu.rcx;
            context.rbx = cpu.rbx;
            context.rax = cpu.rax;
            context.eflags = cpu.eflags;
        }
        #[cfg(target_arch = "x86")]
        {
            context.eflags = cpu.eflags;
            context.edi = cpu.edi;
            context.esi = cpu.esi;
            context.ebp = cpu.ebp;
            context.esp = cpu.esp;
            context.ebx = cpu.ebx;
            context.edx = cpu.edx;
            context.ecx = cpu.ecx;
            context.eax = cpu.eax;
        }
        context.stack = cpu.stack_pointer_value() as *mut usize;
        run_send_pipeline(&state, &mut context);
        #[cfg(target_arch = "x86_64")]
        {
            cpu.r15 = context.r15;
            cpu.r14 = context.r14;
            cpu.r13 = context.r13;
            cpu.r12 = context.r12;
            cpu.r11 = context.r11;
            cpu.r10 = context.r10;
            cpu.r9 = context.r9;
            cpu.r8 = context.r8;
            cpu.rdi = context.rdi;
            cpu.rsi = context.rsi;
            cpu.rbp = context.rbp;
            cpu.rsp = context.rsp;
            cpu.rdx = context.rdx;
            cpu.rcx = context.rcx;
            cpu.rbx = context.rbx;
            cpu.rax = context.rax;
            cpu.eflags = context.eflags;
        }
        #[cfg(target_arch = "x86")]
        {
            cpu.eflags = context.eflags;
            cpu.edi = context.edi;
            cpu.esi = context.esi;
            cpu.ebp = context.ebp;
            cpu.esp = context.esp;
            cpu.ebx = context.ebx;
            cpu.edx = context.edx;
            cpu.ecx = context.ecx;
            cpu.eax = context.eax;
        }
    })
}

trait CpuStackPointer {
    fn stack_pointer_value(&self) -> usize;
}

impl CpuStackPointer for CpuContext {
    #[cfg(target_arch = "x86_64")]
    fn stack_pointer_value(&self) -> usize {
        self.rsp
    }
    #[cfg(target_arch = "x86")]
    fn stack_pointer_value(&self) -> usize {
        self.esp
    }
}

pub unsafe fn install_breakpoint_send(
    registry: &mut HookRegistry,
    address: usize,
    config: HookConfig,
    param: HookParam,
    sink: SharedTextSink,
) -> crate::backend::HookResult<HookId> {
    let line_separator = Arc::from(config.line_separator);
    unsafe {
        install_breakpoint_send_with_separator(
            registry,
            address,
            config,
            param,
            sink,
            line_separator,
        )
    }
}

pub(crate) unsafe fn install_breakpoint_send_with_separator(
    registry: &mut HookRegistry,
    address: usize,
    config: HookConfig,
    param: HookParam,
    sink: SharedTextSink,
    line_separator: Arc<[u16]>,
) -> crate::backend::HookResult<HookId> {
    let (param, line_separator) = bind_line_separator(param, line_separator);
    let identity = param.name();
    let state = Arc::new(InstalledState {
        identity,
        config,
        emitter: TextEmitter::new(sink),
        param,
        line_separator,
    });
    let callback = breakpoint_send_callback(state.clone());
    let id = registry.install_breakpoint(address, callback)?;
    INSTALLED.insert(address, state);
    Ok(id)
}

pub(crate) fn mark_hook_empty(address: usize) {
    let updated = INSTALLED.get(address).map(|table| {
        let mut config = table.config;
        config.hook_type.remove(HookType::HOOK_RETURN);
        config.hook_type.insert(HookType::HOOK_EMPTY);
        InstalledState {
            identity: table.identity.clone(),
            config,
            param: HookParam {
                flags: config.hook_type,
                ..table.param.clone()
            },
            emitter: table.emitter.clone(),
            line_separator: table.line_separator.clone(),
        }
    });
    if let Some(updated) = updated {
        INSTALLED.insert(address, Arc::new(updated));
    }
}

fn decode_event(
    identity: crate::text::HookIdentity,
    text_context: TextContext,
    config: &HookConfig,
    output: ExtractOutput,
) -> Option<TextEvent> {
    use crate::engine::config::SourceEncoding;
    use crate::text::{TextBuffer, TextReadMode, TextReadOptions};

    let bytes = output.bytes;

    if matches!(config.extraction.read.mode, TextReadMode::SingleChar) {
        let buffer = match config.extraction.encoding {
            SourceEncoding::Utf16 => {
                let unit = u16::from_le_bytes([bytes[0], bytes[1]]);
                let text = char::from_u32(u32::from(unit))?.to_string();
                TextBuffer::from_utf8(text.as_bytes(), TextReadOptions::length(text.len())).ok()?
            }
            SourceEncoding::Utf8 | SourceEncoding::Utf32 => {
                let code_point = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                let text = char::from_u32(code_point)?.to_string();
                TextBuffer::from_utf8(text.as_bytes(), TextReadOptions::length(text.len())).ok()?
            }
            SourceEncoding::Ansi { codepage } => {
                let text = decode_ansi(codepage, &bytes)?;
                return Some(TextEvent {
                    hook: identity,
                    context: text_context,
                    text,
                    encoding: TextEncoding::Utf8,
                    source_units: bytes.len(),
                    replaced_invalid: false,
                    raw_bytes: bytes,
                });
            }
        };
        return Some(TextEvent::new(identity, text_context, buffer, bytes));
    }
    let options = config.extraction.read;
    let buffer = match config.extraction.encoding {
        SourceEncoding::Utf8 => TextBuffer::from_utf8(&bytes, options).ok()?,
        SourceEncoding::Utf16 => DECODE_UNITS.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            scratch.clear();
            scratch.extend(
                bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
            );
            TextBuffer::from_utf16(&scratch, options).ok()
        })?,
        SourceEncoding::Utf32 => {
            let mut text = String::with_capacity(bytes.len());
            for quad in bytes.as_chunks::<4>().0 {
                let unit = u32::from_le_bytes([quad[0], quad[1], quad[2], quad[3]]);
                text.push(char::from_u32(unit)?);
            }
            TextBuffer::from_utf8(text.as_bytes(), options).ok()?
        }
        SourceEncoding::Ansi { codepage } => {
            let text = decode_ansi(codepage, &bytes)?;

            return Some(TextEvent {
                hook: identity,
                context: text_context,
                text,
                encoding: TextEncoding::Utf8,
                source_units: bytes.len(),
                replaced_invalid: false,
                raw_bytes: bytes,
            });
        }
    };
    Some(TextEvent::new(identity, text_context, buffer, bytes))
}

const PAGE_SIZE: usize = 4096;

pub struct ProcessMemoryReader;

impl ProcessMemoryReader {
    fn read_validated(&self, addr: usize, dst: &mut [u8]) -> Option<()> {
        if addr == 0 || dst.is_empty() {
            return None;
        }
        let bytes = crate::engine::safe_read::bytes(addr, dst.len())?;
        dst.copy_from_slice(&bytes);
        Some(())
    }
}

impl MemoryReader for ProcessMemoryReader {
    fn read(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        let mut bytes = vec![0u8; len];
        self.read_validated(addr, &mut bytes)?;
        Some(bytes)
    }

    fn read_into(&self, addr: usize, dst: &mut [u8]) -> Option<()> {
        self.read_validated(addr, dst)
    }

    fn read_ptr(&self, addr: usize) -> Option<usize> {
        #[cfg(target_pointer_width = "64")]
        const WIDTH: usize = 8;
        #[cfg(target_pointer_width = "32")]
        const WIDTH: usize = 4;
        let mut bytes = [0u8; WIDTH];
        self.read_validated(addr, &mut bytes)?;
        Some(usize::from_le_bytes(bytes))
    }

    fn read_u32(&self, addr: usize) -> Option<u32> {
        let mut bytes = [0u8; 4];
        self.read_validated(addr, &mut bytes)?;
        Some(u32::from_le_bytes(bytes))
    }

    fn strlen(&self, addr: usize, max: usize) -> Option<usize> {
        if addr == 0 {
            return Some(0);
        }
        let mut total = 0usize;
        let mut cursor = addr;
        while total < max {
            let span = crate::discovery::readable_span_from(cursor)?;
            let take = (max - total)
                .min(span.len())
                .min(PAGE_SIZE - cursor % PAGE_SIZE);
            if take == 0 {
                break;
            }

            let bytes = crate::engine::safe_read::bytes(cursor, take)?;
            match memchr::memchr(0, &bytes) {
                Some(position) => return Some(total + position),
                None => {
                    total += take;
                    cursor = cursor.wrapping_add(take);
                }
            }
        }
        Some(total)
    }

    fn read_available(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        if addr == 0 || len == 0 {
            return None;
        }
        let span = crate::discovery::readable_span_from(addr)?;
        let take = len.min(span.len());

        crate::engine::safe_read::bytes(addr, take)
    }
}

impl HookParam {
    fn name(&self) -> crate::text::HookIdentity {
        let name: String = self
            .name
            .iter()
            .take_while(|&&byte| byte != 0)
            .map(|&byte| byte as char)
            .collect();
        crate::text::HookIdentity {
            id: self.address as u64,
            address: self.address,
            name: std::sync::Arc::from(name.as_str()),
            user_value: self.user_value,
        }
    }
}

#[allow(dead_code)]
fn _callback_slot_types(_f: Option<FilterFun>, _t: Option<TextFun>) {
    let _ = (_f, _t);
}

#[cfg(test)]
#[path = "../tests/unit/install.rs"]
mod tests;
