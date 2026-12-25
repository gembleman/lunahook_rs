use super::*;

use std::{sync::Arc, time::Duration};

#[test]
fn degraded_state_keeps_cc_retryable_and_original_cleanable() {
    assert_eq!(degraded_state(Some(0xcc)), (true, false));
    assert_eq!(degraded_state(Some(0x55)), (false, true));
    assert_eq!(degraded_state(None), (false, true));
}

#[test]
fn reader_drain_has_a_deadline() {
    let entry = Arc::new(Entry::new());
    entry.gate.store(2, Ordering::Release);
    let waiter_entry = Arc::clone(&entry);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let drained = wait_for_readers(&waiter_entry, Duration::from_millis(10));
        done_tx
            .send(drained)
            .expect("reader drain receiver dropped");
    });
    let drained = match done_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(drained) => {
            assert_eq!(entry.readers(), 1, "timeout must keep the reader pinned");
            entry.release();
            drained
        }
        Err(_) => {
            entry.release();
            done_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("reader drain thread did not stop")
        }
    };
    waiter.join().expect("reader drain thread panicked");
    assert!(!drained, "a stuck reader must make bounded drain fail");
}

#[test]
fn pending_without_our_single_step_is_not_claimed() {
    let mut pending = Pending::new();
    assert!(pending.push(3, 7));
    assert_eq!(pending.pop_single_step(), None);
    pending.mark_single_step();
    assert_eq!(pending.pop_single_step(), Some((3, 7)));
}

#[test]
fn breakpoint_remove_failure_is_saved_for_drop_observability() {
    let mut hook = BreakpointHook {
        address: 1,
        active: true,
        warning: None,
    };
    let error = hook.remove().expect_err("unknown entry must fail removal");
    assert!(matches!(hook.warning(), Some(saved) if saved.to_string() == error.to_string()));
}
