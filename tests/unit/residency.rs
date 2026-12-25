use super::*;
use std::sync::mpsc::channel;

#[test]
fn running_threads_keep_the_module_until_they_end() {
    let (release, wait) = channel::<()>();
    adopt(std::thread::spawn(move || {
        let _ = wait.recv();
    }));

    assert!(!adopted_threads_end(Duration::from_millis(50)));

    drop(release);
    assert!(adopted_threads_end(Duration::from_secs(10)));
}
