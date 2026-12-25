#[cfg(windows)]
mod windows_impl {
    use super::super::gate::{CLOSED_OFFSET, callback_gate};
    use super::super::{HookError, HookResult};
    use crate::context::HookContext;
    use iced_x86::{
        BlockEncoder, BlockEncoderOptions, Code, Decoder, DecoderOptions, FlowControl, IcedError,
        Instruction, InstructionBlock, Mnemonic,
    };
    use std::{
        cell::Cell,
        collections::{BTreeMap, BTreeSet, HashMap, btree_map},
        ptr,
        sync::{
            Arc, LazyLock, Mutex, MutexGuard, RwLock,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE},
        System::{
            Diagnostics::Debug::{
                CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_CONTROL_X86, FlushInstructionCache,
                GetThreadContext, ReadProcessMemory, SetThreadContext,
            },
            Memory::{
                MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE,
                PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
                PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
                VirtualQuery,
            },
            Threading::{
                GetCurrentProcess, GetCurrentThreadId, GetThreadId, ResumeThread, SuspendThread,
                THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SET_CONTEXT,
                THREAD_SUSPEND_RESUME,
            },
        },
    };

    #[cfg_attr(
        target_arch = "x86",
        link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
    )]
    #[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
    unsafe extern "system" {
        fn NtGetNextThread(
            process: HANDLE,
            thread: HANDLE,
            access: u32,
            attributes: u32,
            flags: u32,
            next: *mut HANDLE,
        ) -> i32;
        fn NtQueryInformationThread(
            thread: HANDLE,
            class: i32,
            information: *mut std::ffi::c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
    }

    const THREAD_IS_TERMINATED_CLASS: i32 = 20;

    #[repr(C, align(16))]
    struct AlignedContext(CONTEXT);

    const JUMP_LEN: usize = if cfg!(target_arch = "x86_64") { 14 } else { 5 };
    const ENTRY_SLOT_SIZE: usize = 16;
    const TRAMPOLINE_SIZE: usize = 512;
    const CONTEXT_STUB_SIZE: usize = 1024;
    const MAX_READ: usize = 128;

    const DISPATCH_DRAIN_TIMEOUT: Duration = Duration::from_millis(1000);

    struct DispatchState {
        closers: AtomicUsize,
        inflight: AtomicUsize,

        original_entry: usize,
    }

    #[derive(Clone, Copy)]
    struct Layer {
        entry_slot: usize,
        detour: usize,
        observes_context: bool,
    }

    #[derive(Clone)]
    struct PatchSite {
        original: Vec<u8>,
        original_entry: usize,
        layers: Vec<Layer>,
    }

    impl PatchSite {
        fn insert(&mut self, layer: Layer) {
            let index = if layer.observes_context {
                self.layers.len()
            } else {
                self.layers
                    .iter()
                    .position(|other| other.observes_context)
                    .unwrap_or(self.layers.len())
            };
            self.layers.insert(index, layer);
        }

        fn code(&self, target: usize) -> Vec<u8> {
            let Some(top) = self.layers.last() else {
                return self.original.clone();
            };
            let mut code = vec![0x90; self.original.len()];
            code[..JUMP_LEN].copy_from_slice(&jump_code(target, top.detour));
            code
        }

        fn entry_jumps(&self) -> impl Iterator<Item = (usize, usize)> {
            let below = std::iter::once(self.original_entry)
                .chain(self.layers.iter().map(|layer| layer.detour));
            self.layers.iter().map(|layer| layer.entry_slot).zip(below)
        }
    }

    static PATCH_SITES: Mutex<BTreeMap<usize, PatchSite>> = Mutex::new(BTreeMap::new());

    fn patch_sites() -> MutexGuard<'static, BTreeMap<usize, PatchSite>> {
        PATCH_SITES.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn overlapping_site(
        sites: &BTreeMap<usize, PatchSite>,
        target: usize,
        len: usize,
    ) -> Option<usize> {
        sites
            .range(..target.saturating_add(len))
            .rev()
            .find(|&(&other, _)| other != target)
            .filter(|&(&other, site)| other + site.original.len() > target)
            .map(|(&other, _)| other)
    }

    #[derive(Clone, Default)]
    struct Relocation {
        instruction_ips: Vec<(usize, usize)>,
        call_returns: Vec<(usize, usize)>,
    }

    struct SiteChange {
        target: usize,
        site: PatchSite,
        before: Vec<u8>,
        after: Vec<u8>,
        entry_jumps: Vec<(usize, usize)>,
        relocation: Relocation,
        outcome: HookResult<Option<HookError>>,
    }

    impl SiteChange {
        fn new(
            target: usize,
            site: PatchSite,
            before: Vec<u8>,
            retired: &[usize],
            relocation: Relocation,
        ) -> Self {
            let after = site.code(target);
            let entry_jumps = site
                .entry_jumps()
                .chain(retired.iter().map(|&slot| (slot, site.original_entry)))
                .collect();
            Self {
                target,
                site,
                before,
                after,
                entry_jumps,
                relocation,
                outcome: Ok(None),
            }
        }

        fn check_target(&mut self) {
            if !target_holds(self.target, &self.before) && !target_holds(self.target, &self.after) {
                self.outcome = Err(HookError::TargetChanged(self.target));
            }
        }

        unsafe fn write(&mut self) {
            if self.outcome.is_err() {
                return;
            }
            self.outcome = unsafe { replace_code(self.target, &self.before, &self.after) };
            if self.outcome.is_ok() {
                for &(slot, destination) in &self.entry_jumps {
                    unsafe { write_jump(slot as *mut u8, destination) };
                }
            }
        }
    }

    unsafe fn apply_changes(changes: &mut [SiteChange]) -> HookResult<()> {
        let mut instruction_moves = Vec::with_capacity(
            changes
                .iter()
                .map(|change| change.relocation.instruction_ips.len())
                .sum(),
        );
        let mut return_moves = Vec::with_capacity(
            changes
                .iter()
                .map(|change| change.relocation.call_returns.len())
                .sum(),
        );
        let suspended = SuspendedThreads::suspend_other_threads()?;
        for change in changes.iter_mut() {
            change.check_target();
            if change.outcome.is_ok() {
                instruction_moves.extend_from_slice(&change.relocation.instruction_ips);
                return_moves.extend_from_slice(&change.relocation.call_returns);
            }
        }
        instruction_moves.sort_unstable();
        return_moves.sort_unstable();
        suspended.leave_patched_code(&instruction_moves, &return_moves)?;
        for change in changes.iter_mut() {
            unsafe { change.write() };
        }
        drop(suspended);
        for change in changes.iter() {
            for &(slot, _) in &change.entry_jumps {
                unsafe { FlushInstructionCache(GetCurrentProcess(), slot as _, JUMP_LEN) };
            }
        }
        Ok(())
    }

    fn target_holds(target: usize, expected: &[u8]) -> bool {
        let mut current = [0u8; MAX_READ];
        let Some(current) = current.get_mut(..expected.len()) else {
            return false;
        };
        let mut read = 0usize;
        let succeeded = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                target as _,
                current.as_mut_ptr().cast(),
                current.len(),
                &raw mut read,
            )
        } != 0;
        succeeded && read == expected.len() && current == expected
    }

    fn moved_address(moves: &[(usize, usize)], address: usize) -> Option<usize> {
        moves
            .binary_search_by_key(&address, |&(from, _)| from)
            .ok()
            .map(|index| moves[index].1)
    }

    unsafe fn move_return_addresses(stack_pointer: usize, moves: &[(usize, usize)]) {
        let (Some(&(first, _)), Some(&(last, _))) = (moves.first(), moves.last()) else {
            return;
        };
        let slot_size = size_of::<usize>();
        let start = stack_pointer.next_multiple_of(slot_size);
        let mut info = MEMORY_BASIC_INFORMATION::default();
        let queried = unsafe {
            VirtualQuery(
                start as _,
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if queried == 0 || info.State != MEM_COMMIT || info.Protect != PAGE_READWRITE {
            return;
        }
        let end = info.BaseAddress as usize + info.RegionSize;
        for slot in (start..end).step_by(slot_size) {
            let slot = slot as *mut usize;
            let value = unsafe { slot.read_volatile() };
            if (first..=last).contains(&value)
                && let Some(moved) = moved_address(moves, value)
            {
                unsafe { slot.write_volatile(moved) };
            }
        }
    }

    unsafe fn replace_code(
        target: usize,
        before: &[u8],
        after: &[u8],
    ) -> HookResult<Option<HookError>> {
        let mut protection = 0u32;
        if unsafe {
            VirtualProtect(
                target as _,
                after.len(),
                PAGE_EXECUTE_READWRITE,
                &raw mut protection,
            )
        } == 0
        {
            return Err(HookError::ProtectionFailed(unsafe { GetLastError() }));
        }
        let current = unsafe { std::slice::from_raw_parts(target as *const u8, after.len()) };
        let replaceable = current == before || current == after;
        let mut warning = None;
        if replaceable {
            unsafe { ptr::copy_nonoverlapping(after.as_ptr(), target as *mut u8, after.len()) };
            if unsafe { FlushInstructionCache(GetCurrentProcess(), target as _, after.len()) } == 0
            {
                warning = Some(HookError::ApiFailed("FlushInstructionCache", unsafe {
                    GetLastError()
                }));
            }
        }
        let mut ignored = 0u32;
        if unsafe { VirtualProtect(target as _, after.len(), protection, &raw mut ignored) } == 0 {
            warning.get_or_insert(HookError::ApiFailed("VirtualProtect(restore)", unsafe {
                GetLastError()
            }));
        }
        if replaceable {
            Ok(warning)
        } else {
            Err(HookError::TargetChanged(target))
        }
    }

    static DISPATCH_INFLIGHT: LazyLock<RwLock<HashMap<usize, Arc<DispatchState>>>> =
        LazyLock::new(|| RwLock::new(HashMap::new()));

    static RETIRED_EXECUTABLES: LazyLock<Mutex<Vec<(usize, usize)>>> =
        LazyLock::new(|| Mutex::new(Vec::new()));

    fn retire_executable(trampoline: *mut u8, context_stub: *mut u8) {
        RETIRED_EXECUTABLES
            .lock()
            .expect("retired executable lock poisoned")
            .push((trampoline as usize, context_stub as usize));
    }

    fn register_dispatch_counter(target: usize, original_entry: usize) {
        DISPATCH_INFLIGHT
            .write()
            .expect("dispatch inflight poisoned")
            .entry(target)
            .or_insert_with(|| {
                Arc::new(DispatchState {
                    closers: AtomicUsize::new(0),
                    inflight: AtomicUsize::new(0),
                    original_entry,
                })
            });
    }

    fn take_dispatch_counter(target: usize) -> Option<Arc<DispatchState>> {
        DISPATCH_INFLIGHT
            .write()
            .expect("dispatch inflight poisoned")
            .remove(&target)
    }

    fn close_dispatch_counter(target: usize) -> Option<Arc<DispatchState>> {
        let entries = DISPATCH_INFLIGHT
            .write()
            .expect("dispatch inflight poisoned");
        let counter = entries.get(&target).cloned()?;
        counter.closers.fetch_add(1, Ordering::AcqRel);
        Some(counter)
    }

    fn reopen_dispatch_counter(counter: &DispatchState) {
        counter.closers.fetch_sub(1, Ordering::AcqRel);
    }

    fn wait_for_dispatch(counter: &DispatchState, deadline: Instant) -> bool {
        while counter.inflight.load(Ordering::Acquire) != 0 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        counter.inflight.load(Ordering::Acquire) == 0
    }

    pub fn no_inline_hooks() -> bool {
        DISPATCH_INFLIGHT
            .read()
            .expect("dispatch inflight poisoned")
            .is_empty()
    }

    thread_local! {
        static IN_DISPATCH: Cell<bool> = const { Cell::new(false) };
    }

    fn in_dispatch() -> bool {
        IN_DISPATCH.try_with(Cell::get).unwrap_or(true)
    }

    pub(crate) struct CallbackScope(());

    impl Drop for CallbackScope {
        fn drop(&mut self) {
            let _ = IN_DISPATCH.try_with(|flag| flag.set(false));
        }
    }

    pub(crate) fn enter_callback() -> Option<CallbackScope> {
        if in_dispatch() {
            return None;
        }
        IN_DISPATCH.with(|flag| flag.set(true));
        Some(CallbackScope(()))
    }

    pub fn begin_dispatch(target: usize) -> Option<DispatchGuard> {
        let scope = enter_callback()?;
        let entries = DISPATCH_INFLIGHT
            .read()
            .expect("dispatch inflight poisoned");
        let counter = entries.get(&target)?.clone();
        if counter.closers.load(Ordering::Acquire) != 0 {
            return None;
        }
        counter.inflight.fetch_add(1, Ordering::AcqRel);
        drop(entries);
        Some(DispatchGuard {
            counter,
            _scope: scope,
        })
    }

    pub fn original_entry(target: usize) -> Option<usize> {
        let entries = DISPATCH_INFLIGHT
            .read()
            .expect("dispatch inflight poisoned");
        let original_entry = entries.get(&target)?.original_entry;
        (original_entry != 0).then_some(original_entry)
    }

    pub struct DispatchGuard {
        counter: Arc<DispatchState>,
        _scope: CallbackScope,
    }

    impl Drop for DispatchGuard {
        fn drop(&mut self) {
            self.counter.inflight.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub type ContextCallback = unsafe extern "C" fn(*mut HookContext);

    pub struct InlineHook {
        target: usize,
        detour: usize,
        original: Vec<u8>,
        trampoline: *mut u8,
        context_stub: *mut u8,
        relocation: Relocation,
        active: bool,
        may_run: bool,

        disabled: bool,
        warning: Option<HookError>,
    }

    unsafe impl Send for InlineHook {}
    unsafe impl Sync for InlineHook {}

    struct SuspendedThreads {
        threads: Vec<(u32, HANDLE)>,
    }

    impl SuspendedThreads {
        fn suspend_other_threads() -> HookResult<Self> {
            let mut capacity = 256;
            loop {
                let mut suspended = Self {
                    threads: Vec::with_capacity(capacity),
                };
                if unsafe { suspended.suspend_until_stable() }? {
                    return Ok(suspended);
                }
                drop(suspended);
                capacity *= 2;
            }
        }

        unsafe fn suspend_until_stable(&mut self) -> HookResult<bool> {
            loop {
                let known = self.threads.len();
                if !unsafe { self.suspend_new_threads() }? {
                    return Ok(false);
                }
                if self.threads.len() == known {
                    return Ok(true);
                }
            }
        }

        unsafe fn suspend_new_threads(&mut self) -> HookResult<bool> {
            let access = THREAD_SUSPEND_RESUME
                | THREAD_GET_CONTEXT
                | THREAD_SET_CONTEXT
                | THREAD_QUERY_INFORMATION;
            let current_thread_id = unsafe { GetCurrentThreadId() };
            let mut previous: HANDLE = ptr::null_mut();
            let mut previous_is_kept = true;
            let mut has_room = true;
            loop {
                let mut thread: HANDLE = ptr::null_mut();
                let status = unsafe {
                    NtGetNextThread(GetCurrentProcess(), previous, access, 0, 0, &raw mut thread)
                };
                if !previous_is_kept {
                    unsafe { CloseHandle(previous) };
                }
                if status != 0 {
                    return Ok(has_room);
                }
                previous = thread;
                previous_is_kept = false;
                let id = unsafe { GetThreadId(thread) };
                if !has_room
                    || id == current_thread_id
                    || self.threads.iter().any(|&(known, _)| known == id)
                {
                    continue;
                }
                if self.threads.len() == self.threads.capacity() {
                    has_room = false;
                    continue;
                }
                if unsafe { SuspendThread(thread) } == u32::MAX {
                    let error = unsafe { GetLastError() };
                    if error != ERROR_ACCESS_DENIED {
                        unsafe { CloseHandle(thread) };
                        return Err(HookError::ApiFailed("SuspendThread", error));
                    }
                    continue;
                }
                self.threads.push((id, thread));
                if read_control_context(thread)?.is_some() {
                    previous_is_kept = true;
                } else {
                    self.threads.pop();
                    unsafe { ResumeThread(thread) };
                }
            }
        }

        fn leave_patched_code(
            &self,
            instruction_moves: &[(usize, usize)],
            return_moves: &[(usize, usize)],
        ) -> HookResult<()> {
            if instruction_moves.is_empty() {
                return Ok(());
            }
            for &(_, handle) in &self.threads {
                let Some(mut context) = read_control_context(handle)? else {
                    continue;
                };
                unsafe { move_return_addresses(context_stack_pointer(&context.0), return_moves) };
                if let Some(moved) =
                    moved_address(instruction_moves, context_instruction_pointer(&context.0))
                {
                    set_context_instruction_pointer(&mut context.0, moved);
                    if unsafe { SetThreadContext(handle, &raw const context.0) } == 0 {
                        return Err(HookError::ApiFailed("SetThreadContext", unsafe {
                            GetLastError()
                        }));
                    }
                }
            }
            Ok(())
        }
    }

    impl Drop for SuspendedThreads {
        fn drop(&mut self) {
            for &(_, handle) in self.threads.iter().rev() {
                unsafe {
                    ResumeThread(handle);
                    CloseHandle(handle);
                }
            }
        }
    }

    fn read_control_context(thread: HANDLE) -> HookResult<Option<AlignedContext>> {
        let mut context = AlignedContext(CONTEXT {
            ContextFlags: if cfg!(target_arch = "x86_64") {
                CONTEXT_CONTROL_AMD64
            } else {
                CONTEXT_CONTROL_X86
            },
            ..Default::default()
        });
        if unsafe { GetThreadContext(thread, &raw mut context.0) } == 0 {
            let error = unsafe { GetLastError() };
            return if thread_is_terminated(thread) {
                Ok(None)
            } else {
                Err(HookError::ApiFailed("GetThreadContext", error))
            };
        }
        Ok(Some(context))
    }

    fn thread_is_terminated(thread: HANDLE) -> bool {
        let mut terminated = 0u32;
        let status = unsafe {
            NtQueryInformationThread(
                thread,
                THREAD_IS_TERMINATED_CLASS,
                (&raw mut terminated).cast(),
                size_of::<u32>() as u32,
                ptr::null_mut(),
            )
        };
        status == 0 && terminated != 0
    }

    #[cfg(target_arch = "x86_64")]
    fn context_stack_pointer(context: &CONTEXT) -> usize {
        context.Rsp as usize
    }

    #[cfg(target_arch = "x86")]
    fn context_stack_pointer(context: &CONTEXT) -> usize {
        context.Esp as usize
    }

    #[cfg(target_arch = "x86_64")]
    fn context_instruction_pointer(context: &CONTEXT) -> usize {
        context.Rip as usize
    }

    #[cfg(target_arch = "x86")]
    fn context_instruction_pointer(context: &CONTEXT) -> usize {
        context.Eip as usize
    }

    #[cfg(target_arch = "x86_64")]
    fn set_context_instruction_pointer(context: &mut CONTEXT, address: usize) {
        context.Rip = address as u64;
    }

    #[cfg(target_arch = "x86")]
    fn set_context_instruction_pointer(context: &mut CONTEXT, address: usize) {
        context.Eip = address as u32;
    }

    impl InlineHook {
        pub unsafe fn prepare(target: usize, detour: usize) -> HookResult<Self> {
            unsafe { Self::prepare_inner(target, detour, None) }
        }

        pub unsafe fn install(target: usize, detour: usize) -> HookResult<Self> {
            let mut hook = unsafe { Self::prepare_inner(target, detour, None) }?;
            unsafe { hook.enable() }?;
            Ok(hook)
        }

        pub unsafe fn install_with_context(
            target: usize,
            callback: ContextCallback,
        ) -> HookResult<Self> {
            let mut hook = unsafe { Self::prepare_inner(target, 1, Some(callback)) }?;
            unsafe { hook.enable() }?;
            Ok(hook)
        }

        pub unsafe fn prepare_with_context(
            target: usize,
            callback: ContextCallback,
        ) -> HookResult<Self> {
            unsafe { Self::prepare_inner(target, 1, Some(callback)) }
        }

        unsafe fn prepare_inner(
            target: usize,
            detour: usize,
            callback: Option<ContextCallback>,
        ) -> HookResult<Self> {
            if target == 0
                || (callback.is_none() && detour == 0)
                || callback.is_some_and(|value| value as usize == 0)
            {
                return Err(HookError::InvalidAddress);
            }
            let patch_len = JUMP_LEN;
            let readable = unsafe { readable_code_len(target, MAX_READ)? };
            if readable < patch_len {
                return Err(HookError::DecodeFailed(target + readable));
            }
            let mut src = crate::engine::safe_read::bytes(target, readable)
                .ok_or(HookError::DecodeFailed(target))?;
            if let Some(site) = patch_sites().get(&target) {
                let covered = site.original.len().min(src.len());
                src[..covered].copy_from_slice(&site.original[..covered]);
            }
            let mut decoder = Decoder::with_ip(
                if cfg!(target_arch = "x86_64") { 64 } else { 32 },
                &src,
                target as u64,
                DecoderOptions::NONE,
            );
            let mut instructions = Vec::<Instruction>::new();
            let mut stolen_len = 0usize;
            let mut farthest_branch_target = target;
            while stolen_len < patch_len {
                let instruction = decoder.decode();
                if instruction.is_invalid() || instruction.len() == 0 {
                    return Err(HookError::DecodeFailed(target + stolen_len));
                }
                let instruction_ip = target + stolen_len;
                match classify_stolen(&instruction, target, patch_len) {
                    StolenFlow::Continue => {}
                    StolenFlow::Internal(dest) => {
                        farthest_branch_target = farthest_branch_target.max(dest)
                    }
                    StolenFlow::Unsupported => {
                        return Err(HookError::UnsupportedFunction(instruction_ip));
                    }
                    StolenFlow::Terminates => {
                        if instruction_ip >= farthest_branch_target {
                            stolen_len += instruction.len();
                            instructions.push(instruction);
                            break;
                        }
                    }
                }
                stolen_len += instruction.len();
                instructions.push(instruction);
                if stolen_len > MAX_READ - 16 {
                    return Err(HookError::DecodeFailed(target));
                }
            }
            if stolen_len < patch_len && !is_code_padding(&src[stolen_len..patch_len]) {
                return Err(HookError::UnsupportedFunction(target + stolen_len));
            }
            let original = src[..stolen_len.max(patch_len)].to_vec();
            let trampoline = unsafe { allocate_executable_near(target, TRAMPOLINE_SIZE) };
            if trampoline.is_null() {
                return Err(HookError::AllocationFailed);
            }
            let relocated = unsafe { trampoline.add(ENTRY_SLOT_SIZE) };
            let (relocated_code, new_offsets) = match relocate(&instructions, relocated as u64) {
                Ok(v) => v,
                Err(e) => {
                    release_executable(trampoline, TRAMPOLINE_SIZE);
                    return Err(HookError::RelocationFailed(e.to_string()));
                }
            };
            let trampoline_len = relocated_code.len();
            if farthest_branch_target > target
                && relocation_shifts_a_branch_target(
                    &instructions,
                    &new_offsets,
                    trampoline_len,
                    farthest_branch_target,
                )
            {
                release_executable(trampoline, TRAMPOLINE_SIZE);
                return Err(HookError::UnsupportedFunction(target));
            }
            if ENTRY_SLOT_SIZE + trampoline_len + JUMP_LEN > TRAMPOLINE_SIZE {
                release_executable(trampoline, TRAMPOLINE_SIZE);
                return Err(HookError::AllocationFailed);
            }
            let continuation = target + stolen_len;
            unsafe {
                ptr::copy_nonoverlapping(relocated_code.as_ptr(), relocated, trampoline_len);
                write_jump(relocated.add(trampoline_len), continuation);
                write_jump(trampoline, relocated as usize);
            }
            if unsafe {
                FlushInstructionCache(
                    GetCurrentProcess(),
                    trampoline as _,
                    ENTRY_SLOT_SIZE + trampoline_len + JUMP_LEN,
                )
            } == 0
            {
                release_executable(trampoline, TRAMPOLINE_SIZE);
                return Err(HookError::ApiFailed(
                    "FlushInstructionCache(trampoline)",
                    unsafe { GetLastError() },
                ));
            }
            let context_stub = if let Some(callback) = callback {
                match unsafe { allocate_context_stub(callback, trampoline as usize, target) } {
                    Ok(stub) => stub,
                    Err(error) => {
                        release_executable(trampoline, TRAMPOLINE_SIZE);
                        return Err(error);
                    }
                }
            } else {
                ptr::null_mut()
            };
            let patch_detour = if context_stub.is_null() {
                detour
            } else {
                context_stub as usize
            };
            let instruction_ips: Vec<_> = instructions
                .iter()
                .zip(new_offsets.iter())
                .map(|(instruction, &new_offset)| {
                    (
                        instruction.ip() as usize,
                        relocated as usize + new_offset as usize,
                    )
                })
                .collect();
            let call_returns = instructions
                .iter()
                .zip(instruction_ips.iter().skip(1))
                .filter(|(instruction, _)| {
                    matches!(
                        instruction.flow_control(),
                        FlowControl::Call | FlowControl::IndirectCall
                    )
                })
                .map(|(_, &returned)| returned)
                .collect();
            Ok(Self {
                target,
                detour: patch_detour,
                original,
                trampoline,
                context_stub,
                relocation: Relocation {
                    instruction_ips,
                    call_returns,
                },
                active: false,
                may_run: false,
                disabled: false,
                warning: None,
            })
        }

        pub unsafe fn enable(&mut self) -> HookResult<()> {
            if self.active && !self.disabled {
                return Ok(());
            }
            unsafe { Self::enable_batch(std::slice::from_mut(self)) }
        }

        fn layer(&self) -> Layer {
            Layer {
                entry_slot: self.trampoline as usize,
                detour: self.detour,
                observes_context: !self.context_stub.is_null(),
            }
        }

        fn is_patched(&self) -> bool {
            self.active && !self.disabled
        }

        fn fail(&mut self, error: &HookError, first_error: &mut Option<HookError>) {
            self.warning = Some(error.clone());
            first_error.get_or_insert_with(|| error.clone());
        }

        pub unsafe fn enable_batch(hooks: &mut [Self]) -> HookResult<()> {
            if let Some(hook) = hooks.iter().find(|hook| hook.is_patched()) {
                return Err(HookError::AlreadyInstalled(hook.target));
            }
            let mut first_error = None;
            let mut sites = patch_sites();
            let mut planned = BTreeMap::<usize, (PatchSite, Relocation)>::new();
            for hook in hooks.iter_mut() {
                let len = hook.original.len();
                if let Some(other) = overlapping_site(&sites, hook.target, len).or_else(|| {
                    planned
                        .range(..hook.target.saturating_add(len))
                        .rev()
                        .find(|&(&other, _)| other != hook.target)
                        .filter(|&(&other, (site, _))| other + site.original.len() > hook.target)
                        .map(|(&other, _)| other)
                }) {
                    hook.fail(&HookError::AlreadyInstalled(other), &mut first_error);
                    continue;
                }
                let (site, _) =
                    planned
                        .entry(hook.target)
                        .or_insert_with(|| match sites.get(&hook.target) {
                            Some(site) => (site.clone(), Relocation::default()),
                            None => (
                                PatchSite {
                                    original: hook.original.clone(),
                                    original_entry: hook.trampoline as usize + ENTRY_SLOT_SIZE,
                                    layers: Vec::new(),
                                },
                                hook.relocation.clone(),
                            ),
                        });
                site.insert(hook.layer());
                hook.may_run = true;
            }
            let mut changes: Vec<_> = planned
                .into_iter()
                .map(|(target, (site, relocation))| {
                    let before = sites
                        .get(&target)
                        .map_or_else(|| site.original.clone(), |current| current.code(target));
                    SiteChange::new(target, site, before, &[], relocation)
                })
                .collect();
            for change in &changes {
                register_dispatch_counter(change.target, change.site.original_entry);
            }
            if let Err(error) = unsafe { apply_changes(&mut changes) } {
                for change in &mut changes {
                    change.outcome = Err(error.clone());
                }
            }
            for change in changes {
                for hook in hooks.iter_mut().filter(|hook| {
                    change
                        .site
                        .layers
                        .iter()
                        .any(|layer| layer.entry_slot == hook.trampoline as usize)
                }) {
                    match &change.outcome {
                        Ok(warning) => {
                            hook.active = true;
                            hook.disabled = false;
                            hook.warning = warning.clone();
                        }
                        Err(error) => hook.fail(error, &mut first_error),
                    }
                }
                if change.outcome.is_ok() {
                    sites.insert(change.target, change.site);
                } else if !sites.contains_key(&change.target) {
                    let _ = take_dispatch_counter(change.target);
                }
            }
            first_error.map_or(Ok(()), Err)
        }

        pub unsafe fn disable_batch(hooks: &mut [Self]) -> HookResult<()> {
            let mut counters = BTreeMap::new();
            for hook in hooks.iter().filter(|hook| hook.is_patched()) {
                if let btree_map::Entry::Vacant(entry) = counters.entry(hook.target)
                    && let Some(counter) = close_dispatch_counter(hook.target)
                {
                    entry.insert(counter);
                }
            }
            if counters.is_empty() {
                return Ok(());
            }
            let deadline = Instant::now() + DISPATCH_DRAIN_TIMEOUT;
            let busy: BTreeSet<usize> = counters
                .iter()
                .filter(|(_, counter)| !wait_for_dispatch(counter, deadline))
                .map(|(&target, _)| target)
                .collect();

            let mut first_error = None;
            let mut sites = patch_sites();
            let mut removals = BTreeMap::<usize, Vec<usize>>::new();
            for hook in hooks.iter_mut().filter(|hook| hook.is_patched()) {
                if busy.contains(&hook.target) {
                    hook.fail(
                        &HookError::RollbackFailed("DispatchDrainTimeout"),
                        &mut first_error,
                    );
                } else {
                    removals
                        .entry(hook.target)
                        .or_default()
                        .push(hook.trampoline as usize);
                }
            }
            let mut changes: Vec<_> = removals
                .iter()
                .filter_map(|(&target, slots)| {
                    let current = sites.get(&target)?;
                    let mut site = current.clone();
                    site.layers
                        .retain(|layer| !slots.contains(&layer.entry_slot));
                    Some(SiteChange::new(
                        target,
                        site,
                        current.code(target),
                        slots,
                        Relocation::default(),
                    ))
                })
                .collect();
            if !changes.is_empty()
                && let Err(error) = unsafe { apply_changes(&mut changes) }
            {
                for change in &mut changes {
                    change.outcome = Err(error.clone());
                }
            }
            for change in changes {
                let slots = &removals[&change.target];
                for hook in hooks
                    .iter_mut()
                    .filter(|hook| slots.contains(&(hook.trampoline as usize)))
                {
                    match &change.outcome {
                        Ok(warning) => {
                            hook.disabled = true;
                            hook.warning = warning.clone();
                        }
                        Err(error) => hook.fail(error, &mut first_error),
                    }
                }
                if change.outcome.is_ok() {
                    if change.site.layers.is_empty() {
                        sites.remove(&change.target);
                        let _ = take_dispatch_counter(change.target);
                    } else {
                        sites.insert(change.target, change.site);
                    }
                }
            }
            for counter in counters.values() {
                reopen_dispatch_counter(counter);
            }
            first_error.map_or(Ok(()), Err)
        }

        pub fn target(&self) -> usize {
            self.target
        }
        pub fn detour(&self) -> usize {
            self.detour
        }
        pub fn trampoline(&self) -> usize {
            self.trampoline as usize
        }
        pub fn is_active(&self) -> bool {
            self.active
        }

        pub fn is_disabled(&self) -> bool {
            self.disabled
        }
        pub fn warning(&self) -> Option<&HookError> {
            self.warning.as_ref()
        }
        pub fn take_warning(&mut self) -> Option<HookError> {
            self.warning.take()
        }

        pub unsafe fn disable(&mut self) -> HookResult<()> {
            unsafe { Self::disable_batch(std::slice::from_mut(self)) }
        }

        pub unsafe fn remove(&mut self) -> HookResult<()> {
            if !self.active {
                return Ok(());
            }

            unsafe { self.disable() }?;
            retire_executable(self.trampoline, self.context_stub);
            self.trampoline = ptr::null_mut();
            self.context_stub = ptr::null_mut();
            self.active = false;
            self.disabled = false;
            Ok(())
        }

        pub fn release_batch(mut hooks: Vec<Self>) -> HookResult<()> {
            let outcome = unsafe { Self::disable_batch(&mut hooks) };
            let (patched, removed): (Vec<_>, Vec<_>) =
                hooks.into_iter().partition(Self::is_patched);
            stranded_hooks().extend(patched);
            drop(removed);
            outcome
        }

        pub fn release_stranded() -> HookResult<()> {
            let hooks = std::mem::take(&mut *stranded_hooks());
            Self::release_batch(hooks)
        }

        fn take(&mut self) -> Self {
            let taken = Self {
                target: self.target,
                detour: self.detour,
                original: std::mem::take(&mut self.original),
                trampoline: self.trampoline,
                context_stub: self.context_stub,
                relocation: std::mem::take(&mut self.relocation),
                active: self.active,
                may_run: self.may_run,
                disabled: self.disabled,
                warning: self.warning.take(),
            };
            self.trampoline = ptr::null_mut();
            self.context_stub = ptr::null_mut();
            self.active = false;
            taken
        }
    }

    static STRANDED_HOOKS: Mutex<Vec<InlineHook>> = Mutex::new(Vec::new());

    fn stranded_hooks() -> MutexGuard<'static, Vec<InlineHook>> {
        STRANDED_HOOKS.lock().unwrap_or_else(|e| e.into_inner())
    }

    impl Drop for InlineHook {
        fn drop(&mut self) {
            if !self.active && self.may_run {
                if !self.trampoline.is_null() {
                    retire_executable(self.trampoline, self.context_stub);
                }
            } else if !self.active {
                if !self.context_stub.is_null() {
                    release_executable(self.context_stub, CONTEXT_STUB_SIZE);
                    self.context_stub = ptr::null_mut();
                }
                if !self.trampoline.is_null() {
                    release_executable(self.trampoline, TRAMPOLINE_SIZE);
                    self.trampoline = ptr::null_mut();
                }
            } else if let Err(error) = unsafe { self.remove() } {
                eprintln!(
                    "lunahook_rs: InlineHook 제거 실패 ({:#x}): {error}",
                    self.target
                );
                let hook = self.take();
                stranded_hooks().push(hook);
            }
        }
    }

    enum StolenFlow {
        Continue,
        Internal(usize),
        Terminates,
        Unsupported,
    }

    fn classify_stolen(instruction: &Instruction, target: usize, patch_len: usize) -> StolenFlow {
        let flow = instruction.flow_control();
        if matches!(flow, FlowControl::Return) {
            return StolenFlow::Terminates;
        }
        if !matches!(
            flow,
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
        ) {
            return StolenFlow::Continue;
        }
        let dest = instruction.near_branch_target() as usize;
        if (target..target + patch_len).contains(&dest) {
            return StolenFlow::Internal(dest);
        }
        if matches!(
            instruction.mnemonic(),
            Mnemonic::Loop
                | Mnemonic::Loope
                | Mnemonic::Loopne
                | Mnemonic::Jcxz
                | Mnemonic::Jecxz
                | Mnemonic::Jrcxz
        ) {
            return StolenFlow::Unsupported;
        }
        if matches!(flow, FlowControl::UnconditionalBranch) {
            StolenFlow::Terminates
        } else {
            StolenFlow::Continue
        }
    }

    fn relocate(instructions: &[Instruction], rip: u64) -> Result<(Vec<u8>, Vec<u32>), IcedError> {
        let mut zero_length_marker = Instruction::default();
        zero_length_marker.set_code(Code::Zero_bytes);
        let marked: Vec<Instruction> = instructions
            .iter()
            .flat_map(|&instruction| [zero_length_marker, instruction])
            .collect();
        let encoded = BlockEncoder::encode(
            if cfg!(target_arch = "x86_64") { 64 } else { 32 },
            InstructionBlock::new(&marked, rip),
            BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )?;
        let marker_offsets = encoded.new_instruction_offsets.into_iter().step_by(2);
        Ok((encoded.code_buffer, marker_offsets.collect()))
    }

    fn relocation_shifts_a_branch_target(
        instructions: &[Instruction],
        new_offsets: &[u32],
        trampoline_len: usize,
        farthest_branch_target: usize,
    ) -> bool {
        instructions
            .iter()
            .enumerate()
            .filter(|(_, instruction)| (instruction.ip() as usize) < farthest_branch_target)
            .any(|(index, instruction)| {
                let Some(&start) = new_offsets.get(index) else {
                    return true;
                };
                let end = new_offsets
                    .get(index + 1)
                    .map_or(trampoline_len, |&next| next as usize);
                end.saturating_sub(start as usize) != instruction.len()
            })
    }

    fn is_code_padding(bytes: &[u8]) -> bool {
        let Some(&first) = bytes.first() else {
            return true;
        };
        matches!(first, 0xcc | 0x90 | 0x00) && bytes.iter().all(|&byte| byte == first)
    }

    unsafe fn allocate_context_stub(
        callback: ContextCallback,
        trampoline: usize,
        target: usize,
    ) -> HookResult<*mut u8> {
        let size = CONTEXT_STUB_SIZE;
        let stub = if cfg!(target_arch = "x86_64") {
            unsafe {
                VirtualAlloc(
                    ptr::null(),
                    size,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                ) as *mut u8
            }
        } else {
            unsafe { allocate_executable_near(target, size) }
        };
        if stub.is_null() {
            return Err(HookError::AllocationFailed);
        }
        let Some(gate) = callback_gate() else {
            release_executable(stub, size);
            return Err(HookError::AllocationFailed);
        };
        let mut code = Vec::with_capacity(size);
        let emit_shim = if cfg!(target_arch = "x86_64") {
            emit_x64_shim
        } else {
            emit_x86_shim
        };
        emit_shim(
            &mut code,
            callback as usize,
            gate.address(),
            trampoline,
            target,
        );
        if code.len() > size {
            release_executable(stub, size);
            return Err(HookError::AllocationFailed);
        }
        unsafe { ptr::copy_nonoverlapping(code.as_ptr(), stub, code.len()) };
        if unsafe { FlushInstructionCache(GetCurrentProcess(), stub as _, code.len()) } == 0 {
            release_executable(stub, size);
            return Err(HookError::ApiFailed(
                "FlushInstructionCache(context)",
                unsafe { GetLastError() },
            ));
        }
        Ok(stub)
    }

    struct ExecutableBlock {
        base: usize,
        size: usize,
        used: usize,
    }

    #[derive(Default)]
    struct ExecutablePool {
        blocks: Vec<ExecutableBlock>,
        recycled: HashMap<usize, Vec<usize>>,
    }

    static EXECUTABLE_POOL: LazyLock<Mutex<ExecutablePool>> =
        LazyLock::new(|| Mutex::new(ExecutablePool::default()));

    const POOL_BLOCK_SIZE: usize = 0x10000;
    const POOL_SLOT_ALIGN: usize = 16;

    fn pool_slot_size(size: usize) -> usize {
        size.div_ceil(POOL_SLOT_ALIGN) * POOL_SLOT_ALIGN
    }

    fn within_reach(address: usize, target: usize) -> bool {
        cfg!(target_arch = "x86") || address.abs_diff(target) <= i32::MAX as usize
    }

    unsafe fn allocate_executable_near(target: usize, size: usize) -> *mut u8 {
        let slot = pool_slot_size(size);
        let mut pool = EXECUTABLE_POOL.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(slots) = pool.recycled.get_mut(&slot)
            && let Some(position) = slots
                .iter()
                .rposition(|&address| within_reach(address, target))
        {
            return slots.swap_remove(position) as *mut u8;
        }

        if let Some(block) = pool.blocks.iter_mut().find(|block| {
            block.size - block.used >= slot && within_reach(block.base + block.used, target)
        }) {
            let address = block.base + block.used;
            block.used += slot;
            return address as *mut u8;
        }

        let block_size = slot.max(POOL_BLOCK_SIZE);
        let base = unsafe { reserve_executable_near(target, block_size) };
        if base.is_null() {
            return ptr::null_mut();
        }
        pool.blocks.push(ExecutableBlock {
            base: base as usize,
            size: block_size,
            used: slot,
        });
        base
    }

    fn release_executable(address: *mut u8, size: usize) {
        if address.is_null() {
            return;
        }
        EXECUTABLE_POOL
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recycled
            .entry(pool_slot_size(size))
            .or_default()
            .push(address as usize);
    }

    unsafe fn reserve_executable_near(target: usize, size: usize) -> *mut u8 {
        let granularity = 0x10000usize;
        let base = target & !(granularity - 1);

        for step in 0..=32768usize {
            for candidate in [
                base.checked_add(step * granularity),
                base.checked_sub(step * granularity),
            ] {
                let Some(candidate) = candidate else { continue };
                let allocation = unsafe {
                    VirtualAlloc(
                        candidate as _,
                        size,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_EXECUTE_READWRITE,
                    ) as *mut u8
                };
                if !allocation.is_null()
                    && (cfg!(target_arch = "x86")
                        || (allocation as usize).abs_diff(target) <= i32::MAX as usize)
                {
                    return allocation;
                }
                if !allocation.is_null() {
                    unsafe { VirtualFree(allocation as _, 0, MEM_RELEASE) };
                }
            }
        }

        if cfg!(target_arch = "x86") {
            unsafe {
                VirtualAlloc(
                    ptr::null(),
                    size,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                ) as *mut u8
            }
        } else {
            ptr::null_mut()
        }
    }

    fn u32_bytes(value: usize) -> [u8; 4] {
        (value as u32).to_le_bytes()
    }

    fn emit_x64_shim(
        code: &mut Vec<u8>,
        callback: usize,
        gate: usize,
        trampoline: usize,
        target: usize,
    ) {
        const FRAME: usize = 0x1d0;
        const BASE: usize = 32;
        const FLAGS: usize = BASE + 128;
        const STACK: usize = BASE + 136;
        const XMM: usize = BASE + 144;
        code.push(0x9c);
        code.extend_from_slice(&[0x48, 0x81, 0xec]);
        code.extend_from_slice(&u32_bytes(FRAME));

        for (reg, offset) in (8usize..=15).rev().chain([7, 6, 5, 2, 1, 3, 0]).zip([
            0usize, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 96, 104, 112, 120,
        ]) {
            emit_x64_store(code, reg, BASE + offset);
        }

        code.extend_from_slice(&[0x48, 0x8d, 0x84, 0x24]);
        code.extend_from_slice(&u32_bytes(FRAME + 8));
        emit_x64_store(code, 0, BASE + 88);
        emit_x64_store(code, 0, STACK);

        emit_x64_load(code, 0, FRAME);
        emit_x64_store(code, 0, FLAGS);
        for xmm in 0..16 {
            emit_x64_xmm_store(code, xmm, XMM + xmm * 16);
        }

        emit_x64_imm(code, target);
        emit_x64_store(code, 0, BASE + crate::context::CALLBACK_TARGET_OFFSET);
        code.extend_from_slice(&[0x48, 0x89, 0xe3]);
        code.extend_from_slice(&[0x48, 0x83, 0xe4, 0xf0]);
        code.extend_from_slice(&[0x48, 0x83, 0xec, 0x20]);
        emit_x64_imm(code, gate);
        code.extend_from_slice(&[0xf0, 0x48, 0xff, 0x00]);
        code.extend_from_slice(&[0x48, 0x83, 0x78, CLOSED_OFFSET, 0x00]);
        code.extend_from_slice(&[0x75, 0x10]);
        code.extend_from_slice(&[0x48, 0x8d, 0x4b, BASE as u8]);
        emit_x64_imm(code, callback);
        code.extend_from_slice(&[0xff, 0xd0]);
        emit_x64_imm(code, gate);
        code.extend_from_slice(&[0xf0, 0x48, 0xff, 0x08]);
        code.extend_from_slice(&[0x48, 0x89, 0xdc]);
        for xmm in (0..16).rev() {
            emit_x64_xmm_load(code, xmm, XMM + xmm * 16);
        }
        emit_x64_load(code, 0, FLAGS);
        code.push(0x50);
        code.push(0x9d);
        for (reg, offset) in [
            (15usize, 0usize),
            (14, 8),
            (13, 16),
            (12, 24),
            (11, 32),
            (10, 40),
            (9, 48),
            (8, 56),
            (7, 64),
            (6, 72),
            (5, 80),
            (2, 96),
            (1, 104),
            (3, 112),
            (0, 120),
        ] {
            emit_x64_load(code, reg, BASE + offset);
        }
        emit_x64_load(code, 4, BASE + 88);

        code.extend_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
        code.extend_from_slice(&(trampoline as u64).to_le_bytes());
    }

    fn emit_x86_shim(
        code: &mut Vec<u8>,
        callback: usize,
        gate: usize,
        trampoline: usize,
        target: usize,
    ) {
        const FRAME: usize = 0xc0;
        const FLAGS: usize = 0;
        const ESP: usize = 16;
        const STACK: usize = 36;
        const XMM: usize = 40;
        code.push(0x9c);
        code.extend_from_slice(&[0x81, 0xec]);
        code.extend_from_slice(&u32_bytes(FRAME));

        for (reg, offset) in [
            (7usize, 4usize),
            (6, 8),
            (5, 12),
            (3, 20),
            (2, 24),
            (1, 28),
            (0, 32),
        ] {
            emit_x86_store(code, reg, offset);
        }
        code.extend_from_slice(&[0x8d, 0x84, 0x24]);
        code.extend_from_slice(&u32_bytes(FRAME + 4));
        emit_x86_store(code, 0, ESP);

        emit_x86_load(code, 0, FRAME);
        emit_x86_store(code, 0, FLAGS);

        emit_x86_load(code, 0, ESP);
        emit_x86_store(code, 0, STACK);
        for xmm in 0..8 {
            emit_x86_xmm_store(code, xmm, XMM + xmm * 16);
        }

        emit_x86_imm(code, target);
        emit_x86_store(code, 0, crate::context::CALLBACK_TARGET_OFFSET);
        emit_x86_imm(code, gate);
        code.extend_from_slice(&[0xf0, 0xff, 0x00]);
        code.extend_from_slice(&[0x83, 0x78, CLOSED_OFFSET, 0x00]);
        code.extend_from_slice(&[0x75, 0x0b]);
        emit_x86_imm(code, callback);
        code.push(0x54);
        code.extend_from_slice(&[0xff, 0xd0]);
        code.extend_from_slice(&[0x83, 0xc4, 0x04]);
        emit_x86_imm(code, gate);
        code.extend_from_slice(&[0xf0, 0xff, 0x08]);
        for xmm in (0..8).rev() {
            emit_x86_xmm_load(code, xmm, XMM + xmm * 16);
        }
        emit_x86_load(code, 0, FLAGS);
        code.push(0x50);
        code.push(0x9d);
        for (reg, offset) in [
            (0usize, 32usize),
            (1, 28),
            (2, 24),
            (3, 20),
            (5, 12),
            (6, 8),
            (7, 4),
        ] {
            emit_x86_load(code, reg, offset);
        }

        emit_x86_load(code, 4, ESP);
        code.push(0x68);
        code.extend_from_slice(&(trampoline as u32).to_le_bytes());
        code.push(0xc3);
    }

    fn emit_x64_imm(code: &mut Vec<u8>, value: usize) {
        code.extend_from_slice(&[0x48, 0xb8]);
        code.extend_from_slice(&(value as u64).to_le_bytes());
    }
    fn emit_x86_imm(code: &mut Vec<u8>, value: usize) {
        code.push(0xb8);
        code.extend_from_slice(&(value as u32).to_le_bytes());
    }
    fn emit_x64_store(code: &mut Vec<u8>, reg: usize, offset: usize) {
        code.push(0x48 | (((reg >> 3) as u8) << 2));
        code.extend_from_slice(&[0x89, 0x84 | (((reg & 7) as u8) << 3), 0x24]);
        code.extend_from_slice(&u32_bytes(offset));
    }
    fn emit_x64_load(code: &mut Vec<u8>, reg: usize, offset: usize) {
        code.push(0x48 | (((reg >> 3) as u8) << 2));
        code.extend_from_slice(&[0x8b, 0x84 | (((reg & 7) as u8) << 3), 0x24]);
        code.extend_from_slice(&u32_bytes(offset));
    }
    fn emit_x64_xmm_store(code: &mut Vec<u8>, reg: usize, offset: usize) {
        code.push(0xf3);
        if reg >= 8 {
            code.push(0x44);
        }
        code.extend_from_slice(&[0x0f, 0x7f, 0x84 | (((reg & 7) as u8) << 3), 0x24]);
        code.extend_from_slice(&u32_bytes(offset));
    }
    fn emit_x64_xmm_load(code: &mut Vec<u8>, reg: usize, offset: usize) {
        code.push(0xf3);
        if reg >= 8 {
            code.push(0x44);
        }
        code.extend_from_slice(&[0x0f, 0x6f, 0x84 | (((reg & 7) as u8) << 3), 0x24]);
        code.extend_from_slice(&u32_bytes(offset));
    }
    fn emit_x86_store(code: &mut Vec<u8>, reg: usize, offset: usize) {
        code.extend_from_slice(&[0x89, 0x84 | (((reg & 7) as u8) << 3), 0x24]);
        code.extend_from_slice(&u32_bytes(offset));
    }
    fn emit_x86_load(code: &mut Vec<u8>, reg: usize, offset: usize) {
        code.extend_from_slice(&[0x8b, 0x84 | (((reg & 7) as u8) << 3), 0x24]);
        code.extend_from_slice(&u32_bytes(offset));
    }
    fn emit_x86_xmm_store(code: &mut Vec<u8>, reg: usize, offset: usize) {
        code.extend_from_slice(&[0xf3, 0x0f, 0x7f, 0x84 | (((reg & 7) as u8) << 3), 0x24]);
        code.extend_from_slice(&u32_bytes(offset));
    }
    fn emit_x86_xmm_load(code: &mut Vec<u8>, reg: usize, offset: usize) {
        code.extend_from_slice(&[0xf3, 0x0f, 0x6f, 0x84 | (((reg & 7) as u8) << 3), 0x24]);
        code.extend_from_slice(&u32_bytes(offset));
    }

    unsafe fn readable_code_len(address: usize, max: usize) -> HookResult<usize> {
        let mut info = std::mem::MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
        let queried = unsafe {
            VirtualQuery(
                address as _,
                info.as_mut_ptr(),
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if queried == 0 {
            return Err(HookError::ApiFailed("VirtualQuery", unsafe {
                GetLastError()
            }));
        }
        let info = unsafe { info.assume_init() };
        if info.State != MEM_COMMIT
            || info.Protect & (PAGE_NOACCESS | PAGE_GUARD) != 0
            || !is_allowed_code_protection(info.Protect)
        {
            return Err(HookError::InvalidAddress);
        }
        let base = info.BaseAddress as usize;
        let end = base
            .checked_add(info.RegionSize)
            .ok_or(HookError::InvalidAddress)?;
        let available = end.checked_sub(address).ok_or(HookError::InvalidAddress)?;
        Ok(max.min(available))
    }

    fn is_allowed_code_protection(protect: u32) -> bool {
        protect & PAGE_GUARD == 0
            && matches!(
                protect & 0xff,
                PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            )
    }

    #[cfg(target_arch = "x86_64")]
    fn jump_code(_at: usize, target: usize) -> [u8; JUMP_LEN] {
        let mut code = [0; JUMP_LEN];
        code[..2].copy_from_slice(&[0xff, 0x25]);
        code[6..].copy_from_slice(&target.to_le_bytes());
        code
    }

    #[cfg(target_arch = "x86")]
    fn jump_code(at: usize, target: usize) -> [u8; JUMP_LEN] {
        let relative = target.wrapping_sub(at.wrapping_add(JUMP_LEN));
        let mut code = [0xe9; JUMP_LEN];
        code[1..].copy_from_slice(&relative.to_le_bytes());
        code
    }

    unsafe fn write_jump(destination: *mut u8, target: usize) {
        let code = jump_code(destination as usize, target);
        unsafe { ptr::copy_nonoverlapping(code.as_ptr(), destination, JUMP_LEN) };
    }

    #[cfg(test)]
    #[path = "../../../../tests/unit/backend/inline.rs"]
    mod tests;
}

#[cfg(windows)]
pub(crate) use windows_impl::enter_callback;
#[cfg(windows)]
pub use windows_impl::{
    ContextCallback, DispatchGuard, InlineHook, begin_dispatch, no_inline_hooks, original_entry,
};
