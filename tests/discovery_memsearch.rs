#![cfg(windows)]

use lunahook_rs::{
    BytePattern, PageProtection, current_module, find_bytes, query_module_limits,
    reverse_find_bytes, search_memory,
};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_GUARD, PAGE_READWRITE,
    VirtualAlloc, VirtualFree, VirtualProtect,
};

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .expect("test lock")
}

#[test]
fn find_bytes_locates_the_first_match_in_a_validated_span() {
    let _guard = serial();
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    unsafe {
        std::ptr::write_bytes(page as *mut u8, 0, 0x1000);
        std::ptr::copy_nonoverlapping([0x11u8, 0x22, 0x33].as_ptr(), (page + 0x10) as *mut u8, 3);
        std::ptr::copy_nonoverlapping([0x11u8, 0x22, 0x33].as_ptr(), (page + 0x40) as *mut u8, 3);
    }
    let pattern = BytePattern::parse("11 22 33").unwrap();
    assert_eq!(
        find_bytes(&pattern, page, page + 0x1000).unwrap(),
        Some(page + 0x10)
    );
    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}

#[test]
fn reverse_find_bytes_locates_the_last_match_and_respects_the_stop_bound() {
    let _guard = serial();
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    unsafe {
        std::ptr::write_bytes(page as *mut u8, 0, 0x1000);
        std::ptr::copy_nonoverlapping([0x11u8, 0x22, 0x33].as_ptr(), (page + 0x10) as *mut u8, 3);
        std::ptr::copy_nonoverlapping([0x11u8, 0x22, 0x33].as_ptr(), (page + 0x40) as *mut u8, 3);

        std::ptr::copy_nonoverlapping([0x11u8, 0x22, 0x33].as_ptr(), (page + 0x80) as *mut u8, 3);
    }
    let pattern = BytePattern::parse("11 22 33").unwrap();

    assert_eq!(
        reverse_find_bytes(&pattern, page, page + 0x1000).unwrap(),
        Some(page + 0x80)
    );

    assert_eq!(
        reverse_find_bytes(&pattern, page, page + 0x43).unwrap(),
        Some(page + 0x40)
    );

    assert_eq!(
        reverse_find_bytes(&pattern, page, page + 0x42).unwrap(),
        Some(page + 0x10)
    );

    assert_eq!(
        reverse_find_bytes(&pattern, page + 0x11, page + 0x1000).unwrap(),
        Some(page + 0x80)
    );

    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}

#[test]
fn find_bytes_and_reverse_find_bytes_reject_a_span_with_an_unreadable_page() {
    let _guard = serial();
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x2000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    let mut old = 0;
    assert_ne!(
        unsafe {
            VirtualProtect(
                (page + 0x1000) as _,
                0x1000,
                PAGE_READWRITE | PAGE_GUARD,
                &raw mut old,
            )
        },
        0
    );
    let pattern = BytePattern::parse("00 00").unwrap();

    assert!(find_bytes(&pattern, page, page + 0x2000).is_err());
    assert!(reverse_find_bytes(&pattern, page, page + 0x2000).is_err());
    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}

#[test]
fn search_memory_skips_guard_pages_instead_of_erroring() {
    let _guard = serial();
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x2000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    unsafe {
        std::ptr::write_bytes(page as *mut u8, 0, 0x2000);
        std::ptr::copy_nonoverlapping([0xaau8, 0xbb].as_ptr(), (page + 0x10) as *mut u8, 2);

        std::ptr::copy_nonoverlapping([0xaau8, 0xbb].as_ptr(), (page + 0x1500) as *mut u8, 2);
    }
    let mut old = 0;
    assert_ne!(
        unsafe {
            VirtualProtect(
                (page + 0x1000) as _,
                0x1000,
                PAGE_READWRITE | PAGE_GUARD,
                &raw mut old,
            )
        },
        0
    );
    let pattern = BytePattern::parse("aa bb").unwrap();

    let matches = search_memory(&pattern, PageProtection::NoAccess, page, page + 0x2000).unwrap();
    assert_eq!(matches, vec![page + 0x10]);
    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}

#[test]
fn search_memory_filters_by_minimum_protection() {
    let _guard = serial();
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x2000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    unsafe {
        std::ptr::write_bytes(page as *mut u8, 0, 0x2000);
        std::ptr::copy_nonoverlapping([0x12u8, 0x34].as_ptr(), (page + 0x10) as *mut u8, 2);
        std::ptr::copy_nonoverlapping([0x12u8, 0x34].as_ptr(), (page + 0x1010) as *mut u8, 2);
    }
    let mut old = 0;

    assert_ne!(
        unsafe {
            VirtualProtect(
                (page + 0x1000) as _,
                0x1000,
                PAGE_EXECUTE_READ,
                &raw mut old,
            )
        },
        0
    );
    let pattern = BytePattern::parse("12 34").unwrap();

    let all = search_memory(&pattern, PageProtection::ReadOnly, page, page + 0x2000).unwrap();
    assert_eq!(all, vec![page + 0x10, page + 0x1010]);

    let executable_only =
        search_memory(&pattern, PageProtection::Execute, page, page + 0x2000).unwrap();
    assert_eq!(executable_only, vec![page + 0x1010]);

    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}

#[test]
fn query_module_limits_spans_the_current_module_and_stops_at_a_no_access_boundary() {
    let _guard = serial();
    let module = current_module().expect("current module PE image");
    let (start, stop) = query_module_limits(module.base(), 0, PageProtection::ReadOnly)
        .expect("query current module limits");

    assert_eq!(start, module.base());
    assert!(stop > start);
    assert!(stop >= module.base() + 0x1000);
}

#[test]
fn query_module_limits_extent_grows_with_a_lower_protection_threshold() {
    let _guard = serial();
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x3000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    let mut old = 0;

    assert_ne!(
        unsafe {
            VirtualProtect(
                (page + 0x1000) as _,
                0x1000,
                windows_sys::Win32::System::Memory::PAGE_NOACCESS,
                &raw mut old,
            )
        },
        0
    );

    let (start, stop_readonly) = query_module_limits(page, 0, PageProtection::ReadOnly).unwrap();
    assert_eq!(start, page);
    assert_eq!(stop_readonly, page + 0x1000);

    let (_, stop_noaccess) = query_module_limits(page, 0, PageProtection::NoAccess).unwrap();
    assert!(stop_noaccess > stop_readonly);

    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}
