pub(crate) fn bytes(address: usize, bytes: &[u8]) -> bool {
    if address == 0 || bytes.is_empty() {
        return false;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let mut written = 0usize;
        let result = unsafe {
            WriteProcessMemory(
                GetCurrentProcess(),
                address as *mut core::ffi::c_void,
                bytes.as_ptr().cast(),
                bytes.len(),
                &mut written,
            )
        };
        result != 0 && written == bytes.len()
    }
    #[cfg(not(windows))]
    {
        let Some(range) = crate::discovery::readable_range(address, bytes.len()).ok() else {
            return false;
        };
        let Some(end) = address.checked_add(bytes.len()) else {
            return false;
        };
        if range.base() != address || range.base().saturating_add(range.len()) < end {
            return false;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()) };
        true
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/safe_write.rs"]
mod tests;
