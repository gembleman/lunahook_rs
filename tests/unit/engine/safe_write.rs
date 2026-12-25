#[test]
fn invalid_pointer_is_rejected_before_dereference() {
    assert!(!crate::engine::safe_write::bytes(0, &[0x41]));
    assert!(!crate::engine::safe_write::bytes(0x1000, &[]));
}

#[test]
fn valid_buffer_is_written() {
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

    let value = [0x41u8, 0x42, 0x00, 0x43];
    assert!(crate::engine::safe_write::bytes(address, &value));
    assert_eq!(
        crate::engine::safe_read::bytes(address, value.len()),
        Some(value.to_vec())
    );

    unsafe { VirtualFree(address as *mut _, 0, MEM_RELEASE) };
}
