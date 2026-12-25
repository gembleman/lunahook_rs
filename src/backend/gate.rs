use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE, VirtualAlloc,
};

#[repr(C)]
pub(crate) struct CallbackGate {
    entries: AtomicUsize,
    closed: AtomicUsize,
}

pub(crate) const CLOSED_OFFSET: u8 = std::mem::offset_of!(CallbackGate, closed) as u8;

static GATE: LazyLock<Option<&'static CallbackGate>> = LazyLock::new(|| {
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            size_of::<CallbackGate>(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    unsafe { page.cast::<CallbackGate>().as_ref() }
});

impl CallbackGate {
    #[cfg(test)]
    const fn new() -> Self {
        Self {
            entries: AtomicUsize::new(0),
            closed: AtomicUsize::new(0),
        }
    }

    pub(crate) fn address(&self) -> usize {
        std::ptr::from_ref(self) as usize
    }

    pub(crate) fn open(&self) {
        self.closed.store(0, Ordering::SeqCst);
    }

    pub(crate) fn close(&self, timeout: Duration) -> bool {
        self.closed.store(1, Ordering::SeqCst);
        let deadline = Instant::now() + timeout;
        while self.entries.load(Ordering::SeqCst) != 0 {
            if Instant::now() >= deadline {
                self.open();
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }
}

pub(crate) fn callback_gate() -> Option<&'static CallbackGate> {
    *GATE
}

pub(crate) fn close_callbacks(timeout: Duration) -> bool {
    callback_gate().is_none_or(|gate| gate.close(timeout))
}

pub(crate) fn open_callbacks() {
    if let Some(gate) = callback_gate() {
        gate.open();
    }
}

pub(crate) fn gated_exception_handler(handler: usize, gate: &CallbackGate) -> Option<usize> {
    let code = exception_handler_code(handler, gate.address());
    let stub = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            code.len(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    }
    .cast::<u8>();
    if stub.is_null() {
        return None;
    }
    unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), stub, code.len()) };
    Some(stub as usize)
}

#[cfg(target_arch = "x86_64")]
fn exception_handler_code(handler: usize, gate: usize) -> Vec<u8> {
    let mut code = vec![0x48, 0x83, 0xec, 0x28, 0x48, 0xb8];
    code.extend_from_slice(&gate.to_le_bytes());
    code.extend_from_slice(&[0xf0, 0x48, 0xff, 0x00]);
    code.extend_from_slice(&[0x48, 0x83, 0x78, CLOSED_OFFSET, 0x00]);
    code.extend_from_slice(&[0x75, 0x0e]);
    code.extend_from_slice(&[0x48, 0xb8]);
    code.extend_from_slice(&handler.to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0]);
    code.extend_from_slice(&[0xeb, 0x02]);
    code.extend_from_slice(&[0x31, 0xc0]);
    code.extend_from_slice(&[0x48, 0xba]);
    code.extend_from_slice(&gate.to_le_bytes());
    code.extend_from_slice(&[0xf0, 0x48, 0xff, 0x0a]);
    code.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0xc3]);
    code
}

#[cfg(target_arch = "x86")]
fn exception_handler_code(handler: usize, gate: usize) -> Vec<u8> {
    let mut code = vec![0xb8];
    code.extend_from_slice(&gate.to_le_bytes());
    code.extend_from_slice(&[0xf0, 0xff, 0x00]);
    code.extend_from_slice(&[0x83, 0x78, CLOSED_OFFSET, 0x00]);
    code.extend_from_slice(&[0x75, 0x0d]);
    code.extend_from_slice(&[0xff, 0x74, 0x24, 0x04]);
    code.push(0xb8);
    code.extend_from_slice(&handler.to_le_bytes());
    code.extend_from_slice(&[0xff, 0xd0]);
    code.extend_from_slice(&[0xeb, 0x02]);
    code.extend_from_slice(&[0x31, 0xc0]);
    code.push(0xb9);
    code.extend_from_slice(&gate.to_le_bytes());
    code.extend_from_slice(&[0xf0, 0xff, 0x09]);
    code.extend_from_slice(&[0xc2, 0x04, 0x00]);
    code
}

#[cfg(test)]
#[path = "../../tests/unit/backend/gate.rs"]
mod tests;
