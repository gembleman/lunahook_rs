use super::*;
use std::sync::atomic::AtomicI32;

static SEEN: AtomicI32 = AtomicI32::new(0);

unsafe extern "system" fn handler(value: usize) -> i32 {
    SEEN.store(value as i32, Ordering::SeqCst);
    -1
}

#[test]
fn a_closed_gate_answers_for_the_exception_handler() {
    let gate = CallbackGate::new();
    let stub = gated_exception_handler(handler as *const () as usize, &gate).expect("stub");
    let stub: unsafe extern "system" fn(usize) -> i32 = unsafe { std::mem::transmute(stub) };

    assert_eq!(unsafe { stub(41) }, -1);
    assert_eq!(SEEN.load(Ordering::SeqCst), 41);

    assert!(gate.close(Duration::ZERO));
    assert_eq!(unsafe { stub(42) }, 0);
    assert_eq!(SEEN.load(Ordering::SeqCst), 41);

    gate.open();
    assert_eq!(unsafe { stub(43) }, -1);
    assert_eq!(gate.entries.load(Ordering::SeqCst), 0);
}

#[test]
fn closing_waits_for_a_running_callback_and_opens_again_on_timeout() {
    let gate = CallbackGate::new();
    gate.entries.store(1, Ordering::SeqCst);
    assert!(!gate.close(Duration::from_millis(10)));
    assert_eq!(gate.closed.load(Ordering::SeqCst), 0);

    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(30));
            gate.entries.store(0, Ordering::SeqCst);
        });
        assert!(gate.close(Duration::from_secs(10)));
    });
    assert_eq!(gate.closed.load(Ordering::SeqCst), 1);
}
