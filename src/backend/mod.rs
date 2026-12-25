#[cfg(windows)]
pub(crate) mod gate;
pub mod inline;
pub mod veh;

pub type HookResult<T> = Result<T, HookError>;

#[derive(Clone, Debug, thiserror::Error)]
pub enum HookError {
    #[error("invalid or null hook address")]
    InvalidAddress,
    #[error("hook already installed at {0:#x}")]
    AlreadyInstalled(usize),
    #[error("hook not installed at {0:#x}")]
    NotInstalled(usize),
    #[error("target code at {0:#x} was changed by other code")]
    TargetChanged(usize),
    #[error("could not decode instructions at {0:#x}")]
    DecodeFailed(usize),
    #[error("cannot build a safe trampoline for the function at {0:#x}")]
    UnsupportedFunction(usize),
    #[error("trampoline relocation failed: {0}")]
    RelocationFailed(String),
    #[error("executable memory allocation failed")]
    AllocationFailed,
    #[error("VirtualProtect failed with {0:#x}")]
    ProtectionFailed(u32),
    #[error("{0} failed with {1:#x}")]
    ApiFailed(&'static str, u32),
    #[error("relative x86 patch is out of range")]
    PatchOutOfRange,
    #[error("hook callback panicked")]
    CallbackPanicked,
    #[error("hook registry lock is poisoned")]
    RegistryPoisoned,
    #[error("hook registry capacity exhausted")]
    RegistryCapacity,
    #[error("hook rollback failed during {0}")]
    RollbackFailed(&'static str),
}
