use crate::sync::LockExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

static ADOPTED: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());
static PINNED: AtomicBool = AtomicBool::new(false);

const POLL_STEP: Duration = Duration::from_millis(2);

pub(crate) fn adopt(thread: JoinHandle<()>) {
    let mut threads = ADOPTED.lock_ignore_poison();
    join_ended(&mut threads);
    threads.push(thread);
}

pub(crate) fn pin() {
    PINNED.store(true, Ordering::Release);
}

fn pinned() -> bool {
    PINNED.load(Ordering::Acquire)
}

pub(crate) fn settle(timeout: Duration) -> bool {
    !pinned() && adopted_threads_end(timeout) && !pinned()
}

fn adopted_threads_end(timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let mut threads = ADOPTED.lock_ignore_poison();
        join_ended(&mut threads);
        if threads.is_empty() {
            return true;
        }
        drop(threads);
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL_STEP);
    }
}

fn join_ended(threads: &mut Vec<JoinHandle<()>>) {
    for thread in threads.extract_if(.., |thread| thread.is_finished()) {
        let _ = thread.join();
    }
}

#[cfg(test)]
#[path = "../tests/unit/residency.rs"]
mod tests;
