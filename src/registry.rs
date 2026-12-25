use crate::backend::inline::{ContextCallback, InlineHook};
use crate::backend::veh::{BreakpointCallback, BreakpointHook};
use crate::backend::{HookError, HookResult};
use crate::sync::LockExt;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct HookId(u64);

impl HookId {
    pub const fn get(self) -> u64 {
        self.0
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookKind {
    Inline,
    Breakpoint,
    DirectRead,
}

enum HookEntry {
    Inline(InlineHook),
    Breakpoint(BreakpointHook),
    DirectRead(DirectReadHook),
}

impl HookEntry {
    fn kind(&self) -> HookKind {
        match self {
            Self::Inline(_) => HookKind::Inline,
            Self::Breakpoint(_) => HookKind::Breakpoint,
            Self::DirectRead(_) => HookKind::DirectRead,
        }
    }
    fn address(&self) -> usize {
        match self {
            Self::Inline(v) => v.target(),
            Self::Breakpoint(v) => v.address(),
            Self::DirectRead(v) => v.address(),
        }
    }
    fn warning(&self) -> Option<&HookError> {
        match self {
            Self::Inline(hook) => hook.warning(),
            Self::Breakpoint(hook) => hook.warning(),
            Self::DirectRead(_) => None,
        }
    }
    fn take_warning(&mut self) -> Option<HookError> {
        match self {
            Self::Inline(hook) => hook.take_warning(),
            Self::Breakpoint(hook) => hook.take_warning(),
            Self::DirectRead(_) => None,
        }
    }
}

pub struct HookRegistry {
    next_id: AtomicU64,
    entries: HashMap<HookId, HookEntry>,

    remove_observer: Option<Arc<dyn Fn(usize) + Send + Sync>>,
}

impl Default for HookRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl HookRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            entries: HashMap::new(),
            remove_observer: None,
        }
    }

    pub(crate) fn set_remove_observer(&mut self, observer: Arc<dyn Fn(usize) + Send + Sync>) {
        self.remove_observer = Some(observer);
    }

    fn id(&self) -> HookId {
        HookId(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn has_address(&self, address: usize) -> bool {
        self.entries.values().any(|e| e.address() == address)
    }

    pub unsafe fn install_inline(&mut self, target: usize, detour: usize) -> HookResult<HookId> {
        if self.has_address(target) {
            return Err(HookError::AlreadyInstalled(target));
        }
        let hook = unsafe { InlineHook::install(target, detour)? };
        let id = self.id();
        self.entries.insert(id, HookEntry::Inline(hook));
        Ok(id)
    }

    pub unsafe fn install_inline_with_context(
        &mut self,
        target: usize,
        callback: ContextCallback,
    ) -> HookResult<HookId> {
        if self.has_address(target) {
            return Err(HookError::AlreadyInstalled(target));
        }
        let hook = unsafe { InlineHook::install_with_context(target, callback)? };
        let id = self.id();
        self.entries.insert(id, HookEntry::Inline(hook));
        Ok(id)
    }

    pub fn install_breakpoint(
        &mut self,
        address: usize,
        callback: BreakpointCallback,
    ) -> HookResult<HookId> {
        if self.has_address(address) {
            return Err(HookError::AlreadyInstalled(address));
        }
        let hook = BreakpointHook::install(address, callback)?;
        let id = self.id();
        self.entries.insert(id, HookEntry::Breakpoint(hook));
        Ok(id)
    }

    pub fn install_direct_read(&mut self, hook: DirectReadHook) -> HookResult<HookId> {
        if self.has_address(hook.address()) {
            return Err(HookError::AlreadyInstalled(hook.address()));
        }
        let id = self.id();
        self.entries.insert(id, HookEntry::DirectRead(hook));
        Ok(id)
    }

    pub fn remove(&mut self, id: HookId) -> HookResult<()> {
        let Some(entry) = self.entries.get_mut(&id) else {
            return Err(HookError::NotInstalled(id.get() as usize));
        };
        match entry {
            HookEntry::Inline(hook) => unsafe { hook.remove()? },
            HookEntry::Breakpoint(hook) => hook.remove()?,
            HookEntry::DirectRead(hook) => hook.stop(),
        };
        let address = entry.address();
        self.entries.remove(&id);
        if let Some(observer) = &self.remove_observer {
            observer(address);
        }
        Ok(())
    }

    pub fn contains(&self, id: HookId) -> bool {
        self.entries.contains_key(&id)
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn kind(&self, id: HookId) -> Option<HookKind> {
        self.entries.get(&id).map(HookEntry::kind)
    }
    pub fn address(&self, id: HookId) -> Option<usize> {
        self.entries.get(&id).map(HookEntry::address)
    }
    pub fn warning(&self, id: HookId) -> Option<&HookError> {
        self.entries.get(&id).and_then(HookEntry::warning)
    }
    pub fn take_warning(&mut self, id: HookId) -> Option<HookError> {
        self.entries.get_mut(&id).and_then(HookEntry::take_warning)
    }

    pub fn clear(&mut self) -> HookResult<()> {
        let ids: Vec<_> = self.entries.keys().copied().collect();
        let mut first_error = None;
        for id in ids {
            if let Err(e) = self.remove(id)
                && first_error.is_none()
            {
                first_error = Some(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for HookRegistry {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}

pub struct DirectReadHook {
    address: usize,
    wake: Arc<PollWake>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DirectReadHook {
    pub fn new(address: usize, wake: Arc<PollWake>, thread: std::thread::JoinHandle<()>) -> Self {
        Self {
            address,
            wake,
            thread: Some(thread),
        }
    }

    pub fn address(&self) -> usize {
        self.address
    }

    pub fn stop(&mut self) {
        self.wake.signal();
        if let Some(thread) = self.thread.take() {
            crate::residency::adopt(thread);
        }
    }
}

impl Drop for DirectReadHook {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Debug, Default)]
pub struct PollWake {
    stop: std::sync::atomic::AtomicBool,
    mutex: std::sync::Mutex<()>,
    cvar: std::sync::Condvar,
}

impl PollWake {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_stopped(&self) -> bool {
        self.stop.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn while_running(&self, action: impl FnOnce()) -> bool {
        let _guard = self.mutex.lock_ignore_poison();
        let running = !self.is_stopped();
        if running {
            action();
        }
        running
    }

    pub fn wait_poll(&self, timeout: std::time::Duration) -> bool {
        self.wait_poll_inner(timeout, || {})
    }

    #[cfg(test)]
    fn wait_poll_with_hook(
        &self,
        timeout: std::time::Duration,
        after_initial_check: impl FnOnce(),
    ) -> bool {
        self.wait_poll_inner(timeout, after_initial_check)
    }

    fn wait_poll_inner(
        &self,
        timeout: std::time::Duration,
        after_initial_check: impl FnOnce(),
    ) -> bool {
        if self.is_stopped() {
            return false;
        }
        after_initial_check();
        let guard = self.mutex.lock_ignore_poison();

        if self.is_stopped() {
            drop(guard);
            return false;
        }
        let (guard, result) = self
            .cvar
            .wait_timeout(guard, timeout)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        drop(guard);
        !self.is_stopped() && result.timed_out()
    }

    pub fn signal(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _guard = self.mutex.lock_ignore_poison();
        self.cvar.notify_all();
    }
}

#[cfg(test)]
#[path = "../tests/unit/registry.rs"]
mod tests;
