use super::{HostInfo, PipeIo};
use crate::protocol;
use crate::sync::LockExt;
use std::collections::VecDeque;
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, CancelSynchronousIo};

const LOG_LIMIT: usize = 4 * 1024 * 1024;
const TEXT_LIMIT: usize = LOG_LIMIT - 256 * 1024;
const POLL_STEP: Duration = Duration::from_millis(2);
const CANCEL_TIMEOUT: Duration = Duration::from_secs(1);

pub struct WinPipeIo {
    handles: Arc<PipeHandles>,
    queue: Arc<OutQueue>,
    writer: Mutex<Option<JoinHandle<()>>>,
}

struct PipeHandles {
    host: HANDLE,
    hook: HANDLE,
    reading: AtomicBool,
    broken: AtomicBool,
}

unsafe impl Send for PipeHandles {}
unsafe impl Sync for PipeHandles {}

#[derive(Default)]
struct OutQueue {
    state: Mutex<OutState>,
    ready: Condvar,
    space: Condvar,
}

#[derive(Default)]
struct OutState {
    frames: VecDeque<Outgoing>,
    pending_bytes: usize,
    closed: bool,
}

enum Outgoing {
    Frame(Box<[u8]>),
    DroppedNotice(usize),
}

impl WinPipeIo {
    pub(super) fn from_handles(host: HANDLE, hook: HANDLE) -> std::io::Result<Self> {
        let handles = Arc::new(PipeHandles {
            host,
            hook,
            reading: AtomicBool::new(false),
            broken: AtomicBool::new(false),
        });
        let queue = Arc::new(OutQueue::default());
        let writer = std::thread::Builder::new()
            .name("lunahook pipe writer".to_string())
            .spawn({
                let handles = handles.clone();
                let queue = queue.clone();
                move || write_until_closed(&handles, &queue)
            })?;
        Ok(Self {
            handles,
            queue,
            writer: Mutex::new(Some(writer)),
        })
    }

    pub(super) fn shutdown(&self, drain: Duration) {
        self.queue.close();
        let Some(writer) = self.writer.lock_ignore_poison().take() else {
            return;
        };
        if !ends_within(&writer, drain, || {}) {
            self.queue.discard();
            ends_within(&writer, CANCEL_TIMEOUT, || cancel_blocked_write(&writer));
        }
        crate::residency::adopt(writer);
    }
}

impl Drop for WinPipeIo {
    fn drop(&mut self) {
        self.shutdown(Duration::ZERO);
    }
}

impl PipeIo for WinPipeIo {
    fn read_host(&self, buf: &mut [u8]) -> Option<usize> {
        self.handles.read(buf)
    }

    fn write_hook(&self, bytes: &[u8]) -> bool {
        self.queue.push(bytes, usize::MAX)
    }

    fn write_log(&self, bytes: &[u8]) -> bool {
        self.queue.push(bytes, LOG_LIMIT)
    }

    fn write_text(&self, bytes: &[u8]) -> bool {
        self.queue.push(bytes, TEXT_LIMIT)
    }

    fn write_waiting(&self, bytes: &[u8]) -> bool {
        self.queue.push_when_room(bytes, TEXT_LIMIT)
    }
}

impl PipeHandles {
    fn read(&self, buf: &mut [u8]) -> Option<usize> {
        self.reading.store(true, Ordering::SeqCst);
        let mut count = 0u32;
        let ok = !self.broken.load(Ordering::SeqCst)
            && unsafe {
                ReadFile(
                    self.host,
                    buf.as_mut_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    &raw mut count,
                    std::ptr::null_mut(),
                )
            } != 0;
        self.reading.store(false, Ordering::SeqCst);
        ok.then_some(count as usize)
    }

    fn end_reads(&self) {
        self.broken.store(true, Ordering::SeqCst);
        while self.reading.load(Ordering::SeqCst) {
            unsafe { CancelIoEx(self.host, std::ptr::null()) };
            std::thread::sleep(POLL_STEP);
        }
    }

    fn write(&self, bytes: &[u8]) -> bool {
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                self.hook,
                bytes.as_ptr(),
                bytes.len().min(u32::MAX as usize) as u32,
                &raw mut written,
                std::ptr::null_mut(),
            )
        };
        ok != 0 && written as usize == bytes.len()
    }
}

impl Drop for PipeHandles {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.host);
            CloseHandle(self.hook);
        }
    }
}

impl OutQueue {
    fn push(&self, bytes: &[u8], limit: usize) -> bool {
        let mut state = self.state.lock_ignore_poison();
        if state.closed {
            return false;
        }
        if !state.has_room(bytes.len(), limit) {
            state.count_dropped();
            return false;
        }
        self.enqueue(&mut state, bytes);
        true
    }

    fn push_when_room(&self, bytes: &[u8], limit: usize) -> bool {
        let mut state = self.state.lock_ignore_poison();
        while !state.closed && !state.has_room(bytes.len(), limit) {
            state = self
                .space
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        if state.closed {
            return false;
        }
        self.enqueue(&mut state, bytes);
        true
    }

    fn enqueue(&self, state: &mut OutState, bytes: &[u8]) {
        state.pending_bytes += bytes.len();
        state.frames.push_back(Outgoing::Frame(bytes.into()));
        self.ready.notify_one();
    }

    fn next(&self) -> Option<Outgoing> {
        let mut state = self.state.lock_ignore_poison();
        loop {
            if let Some(outgoing) = state.frames.pop_front() {
                return Some(outgoing);
            }
            if state.closed {
                return None;
            }
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn written(&self, len: usize) {
        let mut state = self.state.lock_ignore_poison();
        state.pending_bytes = state.pending_bytes.saturating_sub(len);
        self.space.notify_all();
    }

    fn close(&self) {
        self.state.lock_ignore_poison().closed = true;
        self.ready.notify_all();
        self.space.notify_all();
    }

    fn discard(&self) {
        let mut state = self.state.lock_ignore_poison();
        state.closed = true;
        state.frames.clear();
        state.pending_bytes = 0;
        self.ready.notify_all();
        self.space.notify_all();
    }
}

impl OutState {
    fn count_dropped(&mut self) {
        if let Some(Outgoing::DroppedNotice(count)) = self.frames.back_mut() {
            *count += 1;
        } else {
            self.frames.push_back(Outgoing::DroppedNotice(1));
        }
    }

    fn has_room(&self, len: usize, limit: usize) -> bool {
        self.pending_bytes == 0 || self.pending_bytes.saturating_add(len) <= limit
    }
}

fn write_until_closed(handles: &PipeHandles, queue: &OutQueue) {
    while let Some(outgoing) = queue.next() {
        let delivered = match outgoing {
            Outgoing::Frame(frame) => {
                let delivered = handles.write(&frame);
                queue.written(frame.len());
                delivered
            }
            Outgoing::DroppedNotice(count) => {
                let message = format!(
                    "the host did not read the hook pipe in time: {count} messages dropped"
                );
                protocol::notify_text(
                    HostInfo::Warning,
                    crate::protocol::CP_UTF8,
                    message.as_bytes(),
                )
                .is_none_or(|notice| handles.write(&notice))
            }
        };
        if !delivered {
            queue.discard();
            handles.end_reads();
            return;
        }
    }
}

fn ends_within(writer: &JoinHandle<()>, timeout: Duration, mut nudge: impl FnMut()) -> bool {
    let deadline = Instant::now() + timeout;
    while !writer.is_finished() {
        if Instant::now() >= deadline {
            return false;
        }
        nudge();
        std::thread::sleep(POLL_STEP);
    }
    true
}

fn cancel_blocked_write(writer: &JoinHandle<()>) {
    unsafe { CancelSynchronousIo(writer.as_raw_handle()) };
}

#[cfg(test)]
#[path = "../../tests/unit/host/pipe.rs"]
mod tests;
