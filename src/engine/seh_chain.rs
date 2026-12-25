use crate::discovery::module_info_from_base;

const MAX_CHAIN_LEN: usize = 64;

const CHAIN_END: usize = 0xFFFF_FFFF;

const HANDLER_OFFSET: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SehNode {
    pub node: usize,
    pub handler: usize,
}

pub(crate) fn select_seh_game_node(
    head: usize,
    own_module: (usize, usize),
    one_based_index: usize,
    read_u32: impl Fn(usize) -> Option<u32>,
) -> Option<SehNode> {
    if one_based_index == 0 {
        return None;
    }
    let (base, end) = own_module;
    let mut node = head;
    let mut game_index = 0usize;
    for _ in 0..MAX_CHAIN_LEN {
        if node == 0 || node == CHAIN_END {
            break;
        }
        let next = read_u32(node)? as usize;
        let handler = read_u32(node.wrapping_add(HANDLER_OFFSET))? as usize;
        if !(handler >= base && handler < end) {
            if game_index == one_based_index - 1 {
                return Some(SehNode { node, handler });
            }
            game_index += 1;
        }
        node = next;
    }
    None
}

pub(crate) fn own_module_range() -> Option<(usize, usize)> {
    use windows_sys::Win32::Foundation::HMODULE;
    use windows_sys::Win32::System::LibraryLoader::{
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        GetModuleHandleExW,
    };

    let mut handle: HMODULE = std::ptr::null_mut();
    let address = own_module_range as *const () as *const u16;
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            address,
            &mut handle,
        )
    };
    if ok == 0 || handle.is_null() {
        return None;
    }
    let module = module_info_from_base(handle as usize).ok()?;
    Some((module.base(), module.end()))
}

fn read_fs_exception_list_head() -> usize {
    let value: u32;
    unsafe {
        std::arch::asm!(
            "mov {value}, fs:[0]",
            value = out(reg) value,
            options(nostack, preserves_flags),
        );
    }
    value as usize
}

pub(crate) fn select_live_seh_game_node(one_based_index: usize) -> Option<SehNode> {
    let own_module = own_module_range()?;
    let head = read_fs_exception_list_head();
    select_seh_game_node(
        head,
        own_module,
        one_based_index,
        crate::engine::safe_read::u32,
    )
}

#[cfg(test)]
#[path = "../../tests/unit/engine/seh_chain.rs"]
mod tests;
