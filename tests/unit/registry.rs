use super::*;

#[test]
fn a_stopped_reader_cannot_act_and_stop_waits_for_an_action() {
    let wake = std::sync::Arc::new(PollWake::new());
    let (entered, started) = std::sync::mpsc::channel();
    let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = std::thread::spawn({
        let wake = wake.clone();
        let finished = finished.clone();
        move || {
            wake.while_running(|| {
                entered.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(50));
                finished.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        }
    });
    started.recv().unwrap();
    wake.signal();
    assert!(finished.load(std::sync::atomic::Ordering::SeqCst));
    assert!(reader.join().unwrap());
    assert!(!wake.while_running(|| panic!("the reader was stopped")));
}
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn direct_read_hook(address: usize) -> DirectReadHook {
    let wake = Arc::new(PollWake::new());
    let reader_wake = wake.clone();
    let thread = std::thread::spawn(move || {
        while !reader_wake.is_stopped() {
            std::thread::yield_now();
        }
    });
    DirectReadHook::new(address, wake, thread)
}

#[test]
fn direct_read_rejects_duplicate_address() {
    let mut registry = HookRegistry::new();
    let first = registry
        .install_direct_read(direct_read_hook(0x1234))
        .expect("첫 DirectRead 훅 설치가 성공해야 함");
    let second = registry.install_direct_read(direct_read_hook(0x1234));

    assert_eq!(registry.len(), 1);
    assert!(matches!(second, Err(HookError::AlreadyInstalled(0x1234))));
    assert!(registry.contains(first));
}

#[test]
fn remove_observer_receives_the_removed_address() {
    let seen = Arc::new(AtomicUsize::new(0));
    let callback_seen = Arc::clone(&seen);
    let mut registry = HookRegistry::new();
    registry.set_remove_observer(Arc::new(move |address| {
        callback_seen.store(address, Ordering::Release);
    }));
    let id = registry
        .install_direct_read(direct_read_hook(0x4567))
        .expect("direct read install");

    registry.remove(id).expect("remove");

    assert_eq!(seen.load(Ordering::Acquire), 0x4567);
}

#[test]
fn poll_wake_does_not_lose_signal_between_check_and_wait() {
    let wake = Arc::new(PollWake::new());
    let wake_mutex = wake
        .mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let after_initial_check = Arc::new(Barrier::new(2));
    let waiter_wake = wake.clone();
    let waiter_gate = after_initial_check.clone();
    let waiter = std::thread::spawn(move || {
        let after_check = move || {
            waiter_gate.wait();
        };
        let started = Instant::now();
        let poll = waiter_wake.wait_poll_with_hook(Duration::from_millis(500), after_check);
        (poll, started.elapsed())
    });

    after_initial_check.wait();

    wake.stop.store(true, std::sync::atomic::Ordering::Release);
    wake.cvar.notify_all();
    drop(wake_mutex);
    let (poll, elapsed) = waiter.join().expect("대기 스레드가 종료되어야 함");

    assert!(!poll);
    assert!(
        elapsed < Duration::from_millis(250),
        "통지 뒤 대기가 500ms에 가깝다: {elapsed:?}"
    );
}
