#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct X64Context {
    pub r15: usize,
    pub r14: usize,
    pub r13: usize,
    pub r12: usize,
    pub r11: usize,
    pub r10: usize,
    pub r9: usize,
    pub r8: usize,
    pub rdi: usize,
    pub rsi: usize,
    pub rbp: usize,
    pub rsp: usize,
    pub rdx: usize,
    pub rcx: usize,
    pub rbx: usize,
    pub rax: usize,
    pub rip: usize,
    pub eflags: usize,
}

#[cfg(target_arch = "x86")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct X86Context {
    pub edi: usize,
    pub esi: usize,
    pub ebp: usize,
    pub esp: usize,
    pub ebx: usize,
    pub edx: usize,
    pub ecx: usize,
    pub eax: usize,
    pub eip: usize,
    pub eflags: usize,
}

#[cfg(target_arch = "x86_64")]
pub type CpuContext = X64Context;
#[cfg(target_arch = "x86")]
pub type CpuContext = X86Context;

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CpuContext {
    pub instruction_pointer: usize,
    pub stack_pointer: usize,
    pub flags: usize,
}

impl CpuContext {
    #[cfg(target_arch = "x86_64")]
    pub const fn instruction_pointer(&self) -> usize {
        self.rip
    }
    #[cfg(target_arch = "x86")]
    pub const fn instruction_pointer(&self) -> usize {
        self.eip
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    pub const fn instruction_pointer(&self) -> usize {
        self.instruction_pointer
    }

    #[cfg(target_arch = "x86_64")]
    pub fn set_instruction_pointer(&mut self, value: usize) {
        self.rip = value;
    }
    #[cfg(target_arch = "x86")]
    pub fn set_instruction_pointer(&mut self, value: usize) {
        self.eip = value;
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    pub fn set_instruction_pointer(&mut self, value: usize) {
        self.instruction_pointer = value;
    }

    #[cfg(windows)]
    pub(crate) fn set_trap_flag(&mut self, enabled: bool) {
        #[cfg(target_arch = "x86_64")]
        let flags = &mut self.eflags;
        #[cfg(target_arch = "x86")]
        let flags = &mut self.eflags;
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        let flags = &mut self.flags;
        if enabled {
            *flags |= 0x100;
        } else {
            *flags &= !0x100;
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XmmRegister {
    pub lo: u64,
    pub hi: u64,
}

impl HookContext {
    pub fn stack_slot_ptr(&self, index: usize) -> Option<*const usize> {
        self.stack_slot_address(index)
            .map(|address| address as *const usize)
    }

    pub fn stack_slot_address(&self, index: usize) -> Option<usize> {
        if self.stack.is_null() {
            return None;
        }
        let bytes = index.checked_mul(std::mem::size_of::<usize>())?;
        (self.stack as usize).checked_add(bytes)
    }

    pub unsafe fn read_stack_slot(&self, index: usize) -> Option<usize> {
        let pointer = self.stack_slot_ptr(index)?;
        Some(unsafe { pointer.read() })
    }
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct X64HookContext {
    pub r15: usize,
    pub r14: usize,
    pub r13: usize,
    pub r12: usize,
    pub r11: usize,
    pub r10: usize,
    pub r9: usize,
    pub r8: usize,
    pub rdi: usize,
    pub rsi: usize,
    pub rbp: usize,
    pub rsp: usize,
    pub rdx: usize,
    pub rcx: usize,
    pub rbx: usize,
    pub rax: usize,
    pub eflags: usize,
    pub stack: *mut usize,
    pub xmm: [XmmRegister; 16],
}

#[cfg(target_arch = "x86")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct X86HookContext {
    pub eflags: usize,
    pub edi: usize,
    pub esi: usize,
    pub ebp: usize,
    pub esp: usize,
    pub ebx: usize,
    pub edx: usize,
    pub ecx: usize,
    pub eax: usize,
    pub stack: *mut usize,
    pub xmm: [XmmRegister; 8],
}

#[cfg(target_arch = "x86_64")]
pub type HookContext = X64HookContext;
#[cfg(target_arch = "x86")]
pub type HookContext = X86HookContext;

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct HookContext {
    pub instruction_pointer: usize,
    pub stack: *mut usize,
}

pub const CALLBACK_TARGET_OFFSET: usize = {
    #[cfg(target_arch = "x86_64")]
    {
        std::mem::size_of::<X64HookContext>()
    }
    #[cfg(target_arch = "x86")]
    {
        std::mem::size_of::<X86HookContext>()
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        0
    }
};

impl HookContext {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub unsafe fn callback_target(&self) -> usize {
        let base = self as *const Self as *const u8;
        let slot = unsafe { base.add(CALLBACK_TARGET_OFFSET) } as *const usize;
        unsafe { slot.read_unaligned() }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    pub unsafe fn set_callback_target(&mut self, target: usize) {
        let base = self as *mut Self as *mut u8;
        let slot = unsafe { base.add(CALLBACK_TARGET_OFFSET) } as *mut usize;
        unsafe { slot.write_unaligned(target) };
    }
}

#[cfg(test)]
#[path = "../tests/unit/context.rs"]
mod tests;
