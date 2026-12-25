use super::{HookError, HookResult};
use crate::context::CpuContext;
use std::sync::Arc;

pub type BreakpointCallback = Arc<dyn Fn(&mut CpuContext) + Send + Sync + 'static>;

#[cfg(windows)]
mod windows_impl {
    use super::super::gate::{callback_gate, gated_exception_handler};
    use super::super::inline::enter_callback;
    use super::*;
    use iced_x86::{
        BlockEncoder, BlockEncoderOptions, Decoder, DecoderOptions, FlowControl, InstructionBlock,
    };
    use std::{
        cell::RefCell,
        sync::{
            Mutex, OnceLock,
            atomic::{AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering},
        },
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP, GetLastError},
        System::{
            Diagnostics::Debug::{
                AddVectoredExceptionHandler, EXCEPTION_CONTINUE_EXECUTION,
                EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS, FlushInstructionCache,
                PVECTORED_EXCEPTION_HANDLER, RemoveVectoredExceptionHandler,
            },
            Memory::{
                MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE,
                PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
                PAGE_NOACCESS, VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery,
            },
            Threading::GetCurrentProcess,
        },
    };

    const MAX_ENTRIES: usize = 256;
    const MAX_PENDING_DEPTH: usize = 32;
    const READER_DRAIN_TIMEOUT: Duration = Duration::from_millis(1000);

    const FREE: u8 = 0;
    const DORMANT: u8 = 1;
    const ARMED: u8 = 2;
    const REMOVING: u8 = 3;

    struct Entry {
        address: AtomicUsize,
        original: AtomicU8,
        state: AtomicU8,
        generation: AtomicU64,
        gate: AtomicUsize,
        callback: AtomicPtr<()>,
        relay: AtomicUsize,
        completion: AtomicUsize,
        continuation: AtomicUsize,
    }

    impl Entry {
        const fn new() -> Self {
            Self {
                address: AtomicUsize::new(0),
                original: AtomicU8::new(0),
                state: AtomicU8::new(FREE),
                generation: AtomicU64::new(0),
                gate: AtomicUsize::new(1),
                callback: AtomicPtr::new(std::ptr::null_mut()),
                relay: AtomicUsize::new(0),
                completion: AtomicUsize::new(0),
                continuation: AtomicUsize::new(0),
            }
        }
        fn acquire(&self, generation: u64) -> bool {
            loop {
                if self.generation.load(Ordering::Acquire) != generation
                    || self.state.load(Ordering::Acquire) != ARMED
                {
                    return false;
                }
                let old = self.gate.load(Ordering::Acquire);
                if old & 1 != 0 {
                    return false;
                }
                if self
                    .gate
                    .compare_exchange_weak(old, old + 2, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    if self.generation.load(Ordering::Acquire) == generation
                        && self.state.load(Ordering::Acquire) == ARMED
                    {
                        return true;
                    }
                    self.release();
                    return false;
                }
            }
        }
        fn release(&self) {
            self.gate.fetch_sub(2, Ordering::Release);
        }
        fn close(&self) {
            loop {
                let old = self.gate.load(Ordering::Acquire);
                if old & 1 != 0 {
                    break;
                }
                if self
                    .gate
                    .compare_exchange_weak(old, old | 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
            }
        }
        fn readers(&self) -> usize {
            self.gate.load(Ordering::Acquire) >> 1
        }
    }

    struct State {
        entries: [Entry; MAX_ENTRIES],
        handler: AtomicUsize,
    }

    impl State {
        fn new() -> Self {
            Self {
                entries: std::array::from_fn(|_| Entry::new()),
                handler: AtomicUsize::new(0),
            }
        }
    }

    struct Pending {
        depth: usize,
        slots: [usize; MAX_PENDING_DEPTH],
        generations: [u64; MAX_PENDING_DEPTH],
        single_step: [bool; MAX_PENDING_DEPTH],
    }

    impl Pending {
        const fn new() -> Self {
            Self {
                depth: 0,
                slots: [0; MAX_PENDING_DEPTH],
                generations: [0; MAX_PENDING_DEPTH],
                single_step: [false; MAX_PENDING_DEPTH],
            }
        }
        fn push(&mut self, slot: usize, generation: u64) -> bool {
            if self.depth == MAX_PENDING_DEPTH {
                return false;
            }
            self.slots[self.depth] = slot;
            self.generations[self.depth] = generation;
            self.single_step[self.depth] = false;
            self.depth += 1;
            true
        }
        fn pop(&mut self) -> Option<(usize, u64)> {
            if self.depth == 0 {
                return None;
            }
            self.depth -= 1;
            self.single_step[self.depth] = false;
            Some((self.slots[self.depth], self.generations[self.depth]))
        }
        fn peek(&self) -> Option<(usize, u64)> {
            if self.depth == 0 {
                return None;
            }
            Some((self.slots[self.depth - 1], self.generations[self.depth - 1]))
        }

        fn mark_single_step(&mut self) {
            if self.depth != 0 {
                self.single_step[self.depth - 1] = true;
            }
        }

        fn is_single_step_pending(&self) -> bool {
            self.depth != 0 && self.single_step[self.depth - 1]
        }

        fn pop_single_step(&mut self) -> Option<(usize, u64)> {
            if self.depth == 0 || !self.single_step[self.depth - 1] {
                return None;
            }
            self.pop()
        }
    }

    fn wait_for_readers(entry: &Entry, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while entry.readers() != 0 {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::yield_now();
        }
        true
    }

    thread_local! { static PENDING: RefCell<Pending> = const { RefCell::new(Pending::new()) }; }
    static STATE: OnceLock<State> = OnceLock::new();
    static OPERATIONS: OnceLock<Mutex<()>> = OnceLock::new();

    fn state() -> &'static State {
        STATE.get_or_init(State::new)
    }
    fn operations() -> &'static Mutex<()> {
        OPERATIONS.get_or_init(|| Mutex::new(()))
    }
    pub fn no_veh_handler() -> bool {
        STATE
            .get()
            .is_none_or(|state| state.handler.load(Ordering::Acquire) == 0)
    }

    fn find_entry(state: &State, address: usize) -> Option<usize> {
        state.entries.iter().position(|entry| {
            entry.address.load(Ordering::Acquire) == address
                && entry.state.load(Ordering::Acquire) != FREE
        })
    }
    fn find_completion(state: &State, address: usize) -> Option<usize> {
        state.entries.iter().position(|entry| {
            entry.completion.load(Ordering::Acquire) == address
                && entry.state.load(Ordering::Acquire) != FREE
        })
    }
    fn free_entry(state: &State) -> Option<usize> {
        state
            .entries
            .iter()
            .position(|entry| entry.state.load(Ordering::Acquire) == FREE)
    }
    unsafe fn shutdown_if_empty(state: &State) {
        let handler = state.handler.load(Ordering::Acquire);
        if state
            .entries
            .iter()
            .all(|e| e.state.load(Ordering::Acquire) == FREE)
            && handler != 0
        {
            unsafe {
                RemoveVectoredExceptionHandler(handler as _);
            }
            state.handler.store(0, Ordering::Release);
        }
    }

    pub struct BreakpointHook {
        address: usize,
        active: bool,
        warning: Option<HookError>,
    }
    unsafe impl Send for BreakpointHook {}

    impl BreakpointHook {
        pub fn install(address: usize, callback: BreakpointCallback) -> HookResult<Self> {
            if address == 0 {
                return Err(HookError::InvalidAddress);
            }
            unsafe {
                validate_code_address(address)?;
            }
            let original = unsafe { *(address as *const u8) };
            let (relay, completion, continuation) = unsafe { build_relay(address)? };
            let guard = state();
            let _operation = operations()
                .lock()
                .map_err(|_| HookError::RegistryPoisoned)?;
            if find_entry(guard, address).is_some() {
                unsafe {
                    free_relay(relay);
                }
                return Err(HookError::AlreadyInstalled(address));
            }
            let slot = match free_entry(guard) {
                Some(slot) => slot,
                None => {
                    unsafe {
                        free_relay(relay);
                    }
                    return Err(HookError::RegistryCapacity);
                }
            };
            let entry = &guard.entries[slot];
            let handler = guard.handler.load(Ordering::Acquire);
            if handler == 0 {
                let Some(entry) = gated_handler() else {
                    unsafe {
                        free_relay(relay);
                    }
                    return Err(HookError::AllocationFailed);
                };
                let token = unsafe { AddVectoredExceptionHandler(1, Some(entry)) } as usize;
                if token == 0 {
                    unsafe {
                        free_relay(relay);
                    }
                    return Err(HookError::ApiFailed(
                        "AddVectoredExceptionHandler",
                        unsafe { GetLastError() },
                    ));
                }
                guard.handler.store(token, Ordering::Release);
            }
            let _generation = entry
                .generation
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            entry.address.store(address, Ordering::Release);
            entry.original.store(original, Ordering::Release);
            entry.relay.store(relay, Ordering::Release);
            entry.completion.store(completion, Ordering::Release);
            entry.continuation.store(continuation, Ordering::Release);
            entry.gate.store(0, Ordering::Release);
            entry.callback.store(
                Box::into_raw(Box::new(callback)) as *mut (),
                Ordering::Release,
            );
            entry.state.store(DORMANT, Ordering::Release);
            if let Err(error) = unsafe { patch_byte(address, 0xcc, original) } {
                if matches!(error, HookError::RollbackFailed(_)) {
                    let (armed, _) = degraded_state(current_byte(address));
                    let state = if armed { ARMED } else { DORMANT };
                    entry.state.store(state, Ordering::Release);
                    return Ok(Self {
                        address,
                        active: true,
                        warning: Some(error),
                    });
                } else {
                    entry.close();
                    unsafe {
                        reclaim_entry(entry);
                        shutdown_if_empty(guard);
                    }
                }
                return Err(error);
            }
            entry.state.store(ARMED, Ordering::Release);
            Ok(Self {
                address,
                active: true,
                warning: None,
            })
        }

        pub fn address(&self) -> usize {
            self.address
        }
        pub fn warning(&self) -> Option<&HookError> {
            self.warning.as_ref()
        }
        pub fn take_warning(&mut self) -> Option<HookError> {
            self.warning.take()
        }

        pub fn remove(&mut self) -> HookResult<()> {
            if !self.active {
                return Ok(());
            }
            let guard = state();
            let (slot, generation) = {
                let _operation = operations()
                    .lock()
                    .map_err(|_| HookError::RegistryPoisoned)?;
                let slot = match find_entry(guard, self.address) {
                    Some(slot) => slot,
                    None => {
                        let error = HookError::NotInstalled(self.address);
                        self.warning = Some(error.clone());
                        return Err(error);
                    }
                };
                let entry = &guard.entries[slot];
                if entry.state.load(Ordering::Acquire) != REMOVING {
                    let original = entry.original.load(Ordering::Acquire);
                    if let Err(error) = unsafe { patch_byte(self.address, original, 0xcc) } {
                        self.warning = Some(error.clone());
                        return Err(error);
                    }
                    entry.state.store(REMOVING, Ordering::Release);
                }
                entry.close();
                (slot, entry.generation.load(Ordering::Acquire))
            };
            let entry = &guard.entries[slot];

            if !wait_for_readers(entry, READER_DRAIN_TIMEOUT) {
                let error = HookError::RollbackFailed("reader drain timeout");
                self.warning = Some(error.clone());
                return Err(error);
            }
            let _operation = operations()
                .lock()
                .map_err(|_| HookError::RegistryPoisoned)?;
            if entry.generation.load(Ordering::Acquire) != generation
                || entry.state.load(Ordering::Acquire) != REMOVING
                || entry.readers() != 0
            {
                let error = HookError::RollbackFailed("reader state changed during removal");
                self.warning = Some(error.clone());
                return Err(error);
            }
            unsafe {
                reclaim_entry(entry);
                shutdown_if_empty(guard);
            }
            self.active = false;
            self.warning = None;
            Ok(())
        }
    }

    impl Drop for BreakpointHook {
        fn drop(&mut self) {
            if let Err(error) = self.remove() {
                eprintln!(
                    "lunahook_rs: BreakpointHook 제거 실패 ({:#x}): {error}",
                    self.address
                );
            }
        }
    }

    unsafe fn reclaim_entry(entry: &Entry) {
        let callback = entry.callback.swap(std::ptr::null_mut(), Ordering::AcqRel);
        if !callback.is_null() {
            drop(unsafe { Box::<BreakpointCallback>::from_raw(callback as *mut _) });
        }
        let relay = entry.relay.swap(0, Ordering::AcqRel);
        if relay != 0 {
            unsafe {
                VirtualFree(relay as _, 0, MEM_RELEASE);
            }
        }
        entry.completion.store(0, Ordering::Release);
        entry.continuation.store(0, Ordering::Release);
        entry.address.store(0, Ordering::Release);
        entry.state.store(FREE, Ordering::Release);
        entry.gate.store(1, Ordering::Release);
    }

    unsafe fn build_relay(address: usize) -> HookResult<(usize, usize, usize)> {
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
        let region_start = info.BaseAddress as usize;
        let region_end = region_start
            .checked_add(info.RegionSize)
            .ok_or(HookError::InvalidAddress)?;
        let available = region_end
            .checked_sub(address)
            .ok_or(HookError::InvalidAddress)?
            .min(15);
        if available == 0 {
            return Err(HookError::DecodeFailed(address));
        }
        let bytes = crate::engine::safe_read::bytes(address, available)
            .ok_or(HookError::DecodeFailed(address))?;
        let mut decoder = Decoder::with_ip(
            if cfg!(target_arch = "x86_64") { 64 } else { 32 },
            &bytes,
            address as u64,
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        if instruction.is_invalid()
            || instruction.len() == 0
            || instruction.flow_control() != FlowControl::Next
        {
            return Err(HookError::DecodeFailed(address));
        }
        let relay = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                128,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        } as usize;
        if relay == 0 {
            return Err(HookError::AllocationFailed);
        }
        let encoded = match BlockEncoder::encode(
            if cfg!(target_arch = "x86_64") { 64 } else { 32 },
            InstructionBlock::new(&[instruction], relay as u64),
            BlockEncoderOptions::NONE,
        ) {
            Ok(encoded) => encoded,
            Err(_) => {
                unsafe {
                    VirtualFree(relay as _, 0, MEM_RELEASE);
                }
                return Err(HookError::DecodeFailed(address));
            }
        };
        let trailer_at = relay + encoded.code_buffer.len();
        let continuation = address + instruction.len();
        let trailer = [0xcc];
        let trailer_len = trailer.len();
        unsafe {
            std::ptr::copy_nonoverlapping(
                encoded.code_buffer.as_ptr(),
                relay as *mut u8,
                encoded.code_buffer.len(),
            );
            std::ptr::copy_nonoverlapping(trailer.as_ptr(), trailer_at as *mut u8, trailer_len);
            if FlushInstructionCache(
                GetCurrentProcess(),
                relay as _,
                encoded.code_buffer.len() + trailer_len,
            ) == 0
            {
                VirtualFree(relay as _, 0, MEM_RELEASE);
                return Err(HookError::ApiFailed(
                    "FlushInstructionCache(relay)",
                    GetLastError(),
                ));
            }
        }
        Ok((relay, trailer_at, continuation))
    }

    unsafe fn free_relay(relay: usize) {
        if relay != 0 {
            unsafe {
                VirtualFree(relay as _, 0, MEM_RELEASE);
            }
        }
    }

    unsafe fn patch_byte(address: usize, value: u8, rollback: u8) -> HookResult<()> {
        unsafe {
            validate_code_address(address)?;
        }
        let mut old = 0u32;
        if unsafe { VirtualProtect(address as _, 1, PAGE_EXECUTE_READWRITE, &raw mut old) } == 0 {
            return Err(HookError::ProtectionFailed(unsafe { GetLastError() }));
        }
        unsafe {
            *(address as *mut u8) = value;
        }
        let mut ignored = 0u32;
        if unsafe { VirtualProtect(address as _, 1, old, &raw mut ignored) } == 0 {
            let primary =
                HookError::ApiFailed("VirtualProtect(restore)", unsafe { GetLastError() });
            return Err(match unsafe { rollback_byte(address, rollback, old) } {
                Ok(()) => primary,
                Err(()) => HookError::RollbackFailed("VirtualProtect(restore)"),
            });
        }
        if unsafe { FlushInstructionCache(GetCurrentProcess(), address as _, 1) } == 0 {
            let primary = HookError::ApiFailed("FlushInstructionCache", unsafe { GetLastError() });
            return Err(match unsafe { rollback_byte(address, rollback, old) } {
                Ok(()) => primary,
                Err(()) => HookError::RollbackFailed("FlushInstructionCache"),
            });
        }
        Ok(())
    }

    fn current_byte(address: usize) -> Option<u8> {
        unsafe {
            validate_code_address(address).ok()?;
            Some(*(address as *const u8))
        }
    }

    fn degraded_state(current: Option<u8>) -> (bool, bool) {
        let armed = current == Some(0xcc);
        (armed, !armed)
    }

    fn is_allowed_code_protection(protect: u32) -> bool {
        matches!(
            protect & 0xff,
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        )
    }

    unsafe fn validate_code_address(address: usize) -> HookResult<()> {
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
        Ok(())
    }

    unsafe fn rollback_byte(address: usize, value: u8, old: u32) -> Result<(), ()> {
        let mut writable = 0u32;
        if unsafe { VirtualProtect(address as _, 1, PAGE_EXECUTE_READWRITE, &raw mut writable) }
            == 0
        {
            return Err(());
        }
        unsafe {
            *(address as *mut u8) = value;
        }
        if unsafe { FlushInstructionCache(GetCurrentProcess(), address as _, 1) } == 0 {
            return Err(());
        }
        let mut ignored = 0u32;
        if unsafe { VirtualProtect(address as _, 1, old, &raw mut ignored) } == 0 {
            return Err(());
        }
        Ok(())
    }

    #[inline]
    unsafe fn context_ip(
        context: &windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
    ) -> usize {
        #[cfg(target_arch = "x86_64")]
        {
            context.Rip as usize
        }
        #[cfg(target_arch = "x86")]
        {
            context.Eip as usize
        }
    }

    unsafe fn context_ip_mut(
        context: &mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
        value: usize,
    ) {
        #[cfg(target_arch = "x86_64")]
        {
            context.Rip = value as u64;
        }
        #[cfg(target_arch = "x86")]
        {
            context.Eip = value as u32;
        }
    }

    unsafe fn snapshot(
        context: &windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
    ) -> CpuContext {
        #[cfg(target_arch = "x86_64")]
        {
            CpuContext {
                r15: context.R15 as usize,
                r14: context.R14 as usize,
                r13: context.R13 as usize,
                r12: context.R12 as usize,
                r11: context.R11 as usize,
                r10: context.R10 as usize,
                r9: context.R9 as usize,
                r8: context.R8 as usize,
                rdi: context.Rdi as usize,
                rsi: context.Rsi as usize,
                rbp: context.Rbp as usize,
                rsp: context.Rsp as usize,
                rdx: context.Rdx as usize,
                rcx: context.Rcx as usize,
                rbx: context.Rbx as usize,
                rax: context.Rax as usize,
                rip: context.Rip as usize,
                eflags: context.EFlags as usize,
            }
        }
        #[cfg(target_arch = "x86")]
        {
            CpuContext {
                edi: context.Edi as usize,
                esi: context.Esi as usize,
                ebp: context.Ebp as usize,
                esp: context.Esp as usize,
                ebx: context.Ebx as usize,
                edx: context.Edx as usize,
                ecx: context.Ecx as usize,
                eax: context.Eax as usize,
                eip: context.Eip as usize,
                eflags: context.EFlags as usize,
            }
        }
    }

    unsafe fn apply_snapshot(
        context: &mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
        snapshot: &CpuContext,
    ) {
        #[cfg(target_arch = "x86_64")]
        {
            context.R15 = snapshot.r15 as u64;
            context.R14 = snapshot.r14 as u64;
            context.R13 = snapshot.r13 as u64;
            context.R12 = snapshot.r12 as u64;
            context.R11 = snapshot.r11 as u64;
            context.R10 = snapshot.r10 as u64;
            context.R9 = snapshot.r9 as u64;
            context.R8 = snapshot.r8 as u64;
            context.Rdi = snapshot.rdi as u64;
            context.Rsi = snapshot.rsi as u64;
            context.Rbp = snapshot.rbp as u64;
            context.Rsp = snapshot.rsp as u64;
            context.Rdx = snapshot.rdx as u64;
            context.Rcx = snapshot.rcx as u64;
            context.Rbx = snapshot.rbx as u64;
            context.Rax = snapshot.rax as u64;
            context.Rip = snapshot.rip as u64;
            context.EFlags = snapshot.eflags as u32;
        }
        #[cfg(target_arch = "x86")]
        {
            context.Edi = snapshot.edi as u32;
            context.Esi = snapshot.esi as u32;
            context.Ebp = snapshot.ebp as u32;
            context.Esp = snapshot.esp as u32;
            context.Ebx = snapshot.ebx as u32;
            context.Edx = snapshot.edx as u32;
            context.Ecx = snapshot.ecx as u32;
            context.Eax = snapshot.eax as u32;
            context.Eip = snapshot.eip as u32;
            context.EFlags = snapshot.eflags as u32;
        }
    }

    fn gated_handler() -> PVECTORED_EXCEPTION_HANDLER {
        static STUB: OnceLock<Option<usize>> = OnceLock::new();
        let stub = (*STUB.get_or_init(|| {
            let gate = callback_gate()?;
            gated_exception_handler(vectored_handler as *const () as usize, gate)
        }))?;
        Some(unsafe {
            std::mem::transmute::<usize, unsafe extern "system" fn(*mut EXCEPTION_POINTERS) -> i32>(
                stub,
            )
        })
    }

    unsafe extern "system" fn vectored_handler(pointers: *mut EXCEPTION_POINTERS) -> i32 {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            handle_exception(pointers)
        }));
        result.unwrap_or(EXCEPTION_CONTINUE_SEARCH)
    }

    unsafe fn handle_exception(pointers: *mut EXCEPTION_POINTERS) -> i32 {
        if pointers.is_null()
            || unsafe { (*pointers).ExceptionRecord.is_null() }
            || unsafe { (*pointers).ContextRecord.is_null() }
        {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let record = unsafe { &*(*pointers).ExceptionRecord };
        let context = unsafe { &mut *(*pointers).ContextRecord };
        if record.ExceptionCode == EXCEPTION_BREAKPOINT {
            let reported = record.ExceptionAddress as usize;
            let advanced = unsafe { context_ip(context) }.saturating_sub(1);
            let guard = state();
            if let Some(slot) =
                find_completion(guard, reported).or_else(|| find_completion(guard, advanced))
            {
                let entry = &guard.entries[slot];
                let generation = entry.generation.load(Ordering::Acquire);
                if PENDING.with(|pending| pending.borrow().peek()) != Some((slot, generation)) {
                    return EXCEPTION_CONTINUE_SEARCH;
                }

                let continuation = entry.continuation.load(Ordering::Acquire);
                let _ = PENDING.with(|pending| pending.borrow_mut().pop());
                entry.release();
                unsafe {
                    context_ip_mut(context, continuation);
                    clear_trap_flag(context);
                }
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            let Some(slot) = find_entry(guard, reported).or_else(|| find_entry(guard, advanced))
            else {
                return EXCEPTION_CONTINUE_SEARCH;
            };
            let entry = &guard.entries[slot];

            if entry.state.load(Ordering::Acquire) == REMOVING {
                let address = entry.address.load(Ordering::Acquire);
                unsafe {
                    context_ip_mut(context, address);
                    clear_trap_flag(context);
                }
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            let generation = entry.generation.load(Ordering::Acquire);
            if !entry.acquire(generation) {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            if !PENDING.with(|pending| pending.borrow_mut().push(slot, generation)) {
                entry.release();
                return EXCEPTION_CONTINUE_SEARCH;
            }
            let callback_ptr = entry.callback.load(Ordering::Acquire);
            if callback_ptr.is_null() {
                let _ = PENDING.with(|pending| pending.borrow_mut().pop());
                entry.release();
                return EXCEPTION_CONTINUE_SEARCH;
            }

            let callback = unsafe { &*(callback_ptr as *const BreakpointCallback) };
            let address = entry.address.load(Ordering::Acquire);
            let relay = entry.relay.load(Ordering::Acquire);
            let mut copy = unsafe { snapshot(context) };
            copy.set_instruction_pointer(address);
            copy.set_trap_flag(true);
            if let Some(_scope) = enter_callback() {
                let _ =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| callback(&mut copy)));
            }
            if copy.instruction_pointer() == address {
                copy.set_instruction_pointer(relay);

                copy.set_trap_flag(false);
            } else {
                PENDING.with(|pending| pending.borrow_mut().mark_single_step());
                copy.set_trap_flag(true);
            }
            unsafe {
                apply_snapshot(context, &copy);
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if record.ExceptionCode == EXCEPTION_SINGLE_STEP {
            if !trap_flag_set(context)
                || !PENDING.with(|pending| pending.borrow().is_single_step_pending())
            {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            let Some((slot, generation)) = PENDING.with(|pending| pending.borrow().peek()) else {
                return EXCEPTION_CONTINUE_SEARCH;
            };
            let entry = &state().entries[slot];
            if entry.generation.load(Ordering::Acquire) != generation {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            let _ = PENDING.with(|pending| pending.borrow_mut().pop_single_step());
            entry.release();
            unsafe {
                clear_trap_flag(context);
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        EXCEPTION_CONTINUE_SEARCH
    }

    unsafe fn clear_trap_flag(
        context: &mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
    ) {
        #[cfg(target_arch = "x86_64")]
        {
            context.EFlags &= !0x100;
        }
        #[cfg(target_arch = "x86")]
        {
            context.EFlags &= !0x100;
        }
    }

    fn trap_flag_set(context: &windows_sys::Win32::System::Diagnostics::Debug::CONTEXT) -> bool {
        context.EFlags & 0x100 != 0
    }

    pub use BreakpointHook as PublicBreakpointHook;

    #[cfg(test)]
    #[path = "../../../../tests/unit/backend/veh.rs"]
    mod tests;
}

#[cfg(windows)]
pub use windows_impl::PublicBreakpointHook as BreakpointHook;
#[cfg(windows)]
pub use windows_impl::no_veh_handler;
