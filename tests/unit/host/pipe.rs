use super::*;
use std::sync::mpsc::{Receiver, channel};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};

struct Server(HANDLE);
unsafe impl Send for Server {}

impl Drop for Server {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

impl Server {
    fn read(&self) -> Option<Vec<u8>> {
        let mut buffer = vec![0u8; 64 * 1024];
        let mut count = 0u32;
        let ok = unsafe {
            ReadFile(
                self.0,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &raw mut count,
                std::ptr::null_mut(),
            )
        };
        buffer.truncate(count as usize);
        (ok != 0).then_some(buffer)
    }
}

fn pipe_pair(label: &str) -> (Server, HANDLE) {
    let name: Vec<u16> = format!(r"\\.\pipe\lunahook-test-{label}-{}", std::process::id())
        .encode_utf16()
        .chain([0])
        .collect();
    let server = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            4096,
            4096,
            0,
            std::ptr::null(),
        )
    };
    assert_ne!(server, INVALID_HANDLE_VALUE);
    let client = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(client, INVALID_HANDLE_VALUE);
    (Server(server), client)
}

fn connection(label: &str) -> (Server, Server, WinPipeIo) {
    let (host_server, host) = pipe_pair(&format!("{label}-host"));
    let (hook_server, hook) = pipe_pair(&format!("{label}-hook"));
    let io = WinPipeIo::from_handles(host, hook).expect("writer thread");
    (host_server, hook_server, io)
}

fn numbered(index: u32) -> Vec<u8> {
    let mut frame = vec![0u8; 8192];
    frame[..4].copy_from_slice(&index.to_le_bytes());
    frame
}

fn fill_until_dropped(io: &WinPipeIo) -> u32 {
    (0..)
        .find(|&index| !io.write_text(&numbered(index)))
        .expect("a full queue must drop text")
}

#[test]
fn a_host_that_does_not_read_never_blocks_the_caller() {
    let (_host, hook, io) = connection("slow");
    let started = Instant::now();
    let accepted = fill_until_dropped(&io);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(accepted as usize * 8192 <= TEXT_LIMIT + 8192);
    assert!(io.write_hook(b"control"), "control frames are always kept");

    for index in 0..accepted {
        assert_eq!(hook.read().expect("queued text")[..4], index.to_le_bytes());
    }
    let notice = hook.read().expect("dropped notice");
    assert!(
        notice
            .windows(b"1 messages dropped".len())
            .any(|window| window == b"1 messages dropped")
    );
    assert_eq!(hook.read().expect("control frame"), b"control");
    assert!(io.write_text(&numbered(0)), "text flows again");
}

#[test]
fn control_frames_pass_a_queue_that_refuses_logs() {
    let (_host, _hook, io) = connection("control");
    while io.write_log(&numbered(0)) {}
    assert!(io.write_hook(&numbered(1)));
    io.shutdown(Duration::ZERO);
}

#[test]
fn a_broken_hook_pipe_ends_the_host_read() {
    let (_host, hook, io) = connection("broken");
    let io = Arc::new(io);
    let (report, result) = channel();
    std::thread::spawn({
        let io = io.clone();
        move || report.send(io.read_host(&mut [0u8; 16])).unwrap()
    });
    assert!(result.recv_timeout(Duration::from_millis(50)).is_err());
    drop(hook);
    io.write_hook(b"late");
    assert_eq!(result.recv_timeout(Duration::from_secs(5)), Ok(None));
    assert_eq!(io.read_host(&mut [0u8; 16]), None);
}

#[test]
fn shutdown_ends_a_blocked_writer() {
    let (_host, _hook, io) = connection("stuck");
    fill_until_dropped(&io);
    let started = Instant::now();
    io.shutdown(Duration::from_millis(50));
    assert!(started.elapsed() < Duration::from_millis(900));
    assert!(!io.write_hook(b"late"));
}

#[test]
fn shutdown_sends_what_is_already_queued() {
    let (_host, hook, io) = connection("drain");
    let reader = std::thread::spawn(move || (0..20).map(|_| hook.read()).collect::<Vec<_>>());
    for index in 0..20 {
        assert!(io.write_text(&numbered(index)));
    }
    io.shutdown(Duration::from_secs(10));
    for (index, frame) in reader.join().unwrap().into_iter().enumerate() {
        assert_eq!(frame.expect("frame")[..4], (index as u32).to_le_bytes());
    }
}

#[test]
fn a_waiting_write_is_released_by_room() {
    let (_host, hook, io) = connection("room");
    let accepted = fill_until_dropped(&io);
    let io = Arc::new(io);
    let (waiter, result) = spawn_blocked_write(&io);
    for _ in 0..accepted / 2 {
        hook.read().expect("queued text");
    }
    assert!(result.recv_timeout(Duration::from_secs(10)).unwrap());
    waiter.join().unwrap();
}

#[test]
fn a_waiting_write_is_released_by_shutdown() {
    let (_host, _hook, io) = connection("closing");
    fill_until_dropped(&io);
    let io = Arc::new(io);
    let (waiter, result) = spawn_blocked_write(&io);
    io.shutdown(Duration::ZERO);
    assert!(!result.recv_timeout(Duration::from_secs(10)).unwrap());
    waiter.join().unwrap();
}

fn spawn_blocked_write(io: &Arc<WinPipeIo>) -> (JoinHandle<()>, Receiver<bool>) {
    let io = io.clone();
    let (report, result) = channel();
    let waiter = std::thread::spawn(move || report.send(io.write_waiting(&numbered(0))).unwrap());
    assert!(result.recv_timeout(Duration::from_millis(50)).is_err());
    (waiter, result)
}
