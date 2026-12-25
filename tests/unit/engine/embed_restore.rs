use super::RestoreSlot;

#[test]
fn save_then_restore_round_trips_bytes() {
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

    let original = [0x11u8, 0x22, 0x33, 0x44];
    assert!(crate::engine::safe_write::bytes(address, &original));

    let slot = RestoreSlot::new();
    assert!(slot.save(address, original.len()));

    let mutated = [0xaa, 0xbb, 0xcc, 0xdd];
    assert!(crate::engine::safe_write::bytes(address, &mutated));
    assert_eq!(
        crate::engine::safe_read::bytes(address, original.len()),
        Some(mutated.to_vec())
    );

    slot.restore();
    assert_eq!(
        crate::engine::safe_read::bytes(address, original.len()),
        Some(original.to_vec())
    );

    unsafe { VirtualFree(address as *mut _, 0, MEM_RELEASE) };
}

#[test]
fn restore_without_save_is_noop() {
    let slot = RestoreSlot::new();
    slot.restore();
}

#[test]
fn save_on_invalid_address_returns_false() {
    let slot = RestoreSlot::new();
    assert!(!slot.save(0, 4));
    slot.restore();
}
