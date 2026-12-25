#[test]
fn invalid_pointer_is_rejected_before_dereference() {
    assert_eq!(crate::engine::safe_read::bytes(1, 1), None);
    assert_eq!(crate::engine::safe_read::u32(1), None);
}

#[test]
fn valid_buffer_is_read() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    let address = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(address, 0);
    let value = [0x41, 0x42, 0x00, 0x43];
    unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), address as *mut u8, value.len()) };
    assert_eq!(
        crate::engine::safe_read::c_string(address, value.len()),
        b"AB"
    );
    unsafe { VirtualFree(address as *mut _, 0, MEM_RELEASE) };
}

#[test]
fn wide_raw_reads_through_embedded_null_unlike_wide_string() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    let address = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(address, 0);
    let units: [u16; 4] = [0x41, 0x00, 0x42, 0x00];
    unsafe {
        std::ptr::copy_nonoverlapping(units.as_ptr(), address as *mut u16, units.len());
    }

    assert_eq!(
        crate::engine::safe_read::wide_string(address, 10),
        vec![0x41],
        "wide_string은 첫 널에서 멈춘다"
    );
    assert_eq!(
        crate::engine::safe_read::wide_raw(address, 4),
        vec![0x41, 0x00, 0x42, 0x00],
        "wide_raw는 임베드 널을 지나 상한까지 읽는다"
    );
    assert_eq!(
        crate::engine::safe_read::wide_raw(address, 2),
        vec![0x41, 0x00]
    );
    assert_eq!(crate::engine::safe_read::wide_raw(0, 10), Vec::<u16>::new());
    assert_eq!(
        crate::engine::safe_read::wide_raw(address, 0),
        Vec::<u16>::new()
    );

    unsafe { VirtualFree(address as *mut _, 0, MEM_RELEASE) };
}

#[test]
fn c_string_crosses_page_boundary_correctly() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    const PAGE_SIZE: usize = 4096;
    let base = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            PAGE_SIZE * 2,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(base, 0);

    let value = b"Hi there\0";
    let start = base + PAGE_SIZE - 3;
    unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), start as *mut u8, value.len()) };

    assert_eq!(
        crate::engine::safe_read::c_string(start, value.len()),
        b"Hi there"
    );

    unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) };
}

#[test]
fn c_string_reads_up_to_null_when_next_page_is_reserved_only() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    const PAGE_SIZE: usize = 4096;
    let reserved =
        unsafe { VirtualAlloc(std::ptr::null(), PAGE_SIZE * 2, MEM_RESERVE, PAGE_READWRITE) }
            as usize;
    assert_ne!(reserved, 0);
    let committed =
        unsafe { VirtualAlloc(reserved as *const _, PAGE_SIZE, MEM_COMMIT, PAGE_READWRITE) }
            as usize;
    assert_eq!(committed, reserved);

    let value = b"Hello\0";
    unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), reserved as *mut u8, value.len()) };

    assert_eq!(
        crate::engine::safe_read::c_string(reserved, PAGE_SIZE * 2),
        b"Hello"
    );

    unsafe { VirtualFree(reserved as *mut _, 0, MEM_RELEASE) };
}

fn committed_then_unmapped_page() -> usize {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };
    const PAGE_SIZE: usize = 4096;
    let reserved =
        unsafe { VirtualAlloc(std::ptr::null(), PAGE_SIZE * 2, MEM_RESERVE, PAGE_READWRITE) }
            as usize;
    assert_ne!(reserved, 0);
    let committed =
        unsafe { VirtualAlloc(reserved as *const _, PAGE_SIZE, MEM_COMMIT, PAGE_READWRITE) }
            as usize;
    assert_eq!(committed, reserved);
    reserved
}

#[test]
fn find_byte_succeeds_when_window_crosses_into_unmapped_page() {
    use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
    const PAGE_SIZE: usize = 4096;
    let base = committed_then_unmapped_page();
    let start = base + PAGE_SIZE - 32;
    unsafe { std::ptr::write_bytes(start as *mut u8, 0x41, 32) };
    unsafe { *((start + 16) as *mut u8) = 0xe8 };

    assert!(crate::engine::safe_read::bytes(start, PAGE_SIZE).is_none());
    assert_eq!(
        crate::engine::safe_read::find_byte(start, 0xe8, PAGE_SIZE),
        Some(16)
    );

    unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) };
}

#[test]
fn find_byte_returns_none_when_missing_before_unmapped_page() {
    use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
    const PAGE_SIZE: usize = 4096;
    let base = committed_then_unmapped_page();
    let start = base + PAGE_SIZE - 32;
    unsafe { std::ptr::write_bytes(start as *mut u8, 0x41, 32) };

    assert_eq!(
        crate::engine::safe_read::find_byte(start, 0xe8, PAGE_SIZE),
        None
    );
    assert_eq!(crate::engine::safe_read::find_byte(start, 0xe8, 32), None);
    assert_eq!(
        crate::engine::safe_read::find_byte(start, 0x41, 32),
        Some(0)
    );
    assert_eq!(crate::engine::safe_read::find_byte(0, 0, 16), None);

    unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) };
}

#[test]
fn find_byte_crosses_mapped_page_boundary() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    const PAGE_SIZE: usize = 4096;
    let base = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            PAGE_SIZE * 2,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(base, 0);
    unsafe { std::ptr::write_bytes(base as *mut u8, 0x41, PAGE_SIZE * 2) };
    unsafe { *((base + PAGE_SIZE + 5) as *mut u8) = 0 };

    assert_eq!(
        crate::engine::safe_read::find_byte(base + PAGE_SIZE - 3, 0, PAGE_SIZE),
        Some(8)
    );
    assert_eq!(
        crate::engine::safe_read::find_byte(base + PAGE_SIZE - 3, 0, 8),
        None
    );

    unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) };
}

#[test]
#[cfg(windows)]
fn concurrent_protection_change_does_not_crash() {
    const CHILD_ENV: &str = "LUNAHOOK_SAFE_READ_RACE_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .env(CHILD_ENV, "1")
            .args([
                "--exact",
                "engine::safe_read::tests::concurrent_protection_change_does_not_crash",
                "--nocapture",
            ])
            .status()
            .unwrap();
        assert!(status.success(), "safe read race crashed child: {status}");
        return;
    }

    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc,
        VirtualFree, VirtualProtect,
    };

    let address = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(address, 0);
    unsafe { std::ptr::write_bytes(address as *mut u8, 0x41, 0x1000) };

    let done = Arc::new(AtomicBool::new(false));
    let worker_done = Arc::clone(&done);
    let worker = std::thread::spawn(move || {
        for _ in 0..10_000 {
            let mut old = 0;
            assert_ne!(
                unsafe { VirtualProtect(address as *const _, 0x1000, PAGE_NOACCESS, &raw mut old) },
                0
            );
            std::thread::yield_now();
            assert_ne!(
                unsafe {
                    VirtualProtect(address as *const _, 0x1000, PAGE_READWRITE, &raw mut old)
                },
                0
            );
        }
        worker_done.store(true, Ordering::Release);
    });

    while !done.load(Ordering::Acquire) {
        let _ = crate::engine::safe_read::bytes(address, 0x1000);
    }
    worker.join().unwrap();
    unsafe { VirtualFree(address as *mut _, 0, MEM_RELEASE) };
}
