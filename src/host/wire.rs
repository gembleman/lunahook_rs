use super::*;

pub trait PipeIo: Send + Sync + 'static {
    fn read_host(&self, buf: &mut [u8]) -> Option<usize>;

    fn write_hook(&self, bytes: &[u8]) -> bool;

    fn write_log(&self, bytes: &[u8]) -> bool {
        self.write_hook(bytes)
    }

    fn write_text(&self, bytes: &[u8]) -> bool {
        self.write_hook(bytes)
    }

    fn write_waiting(&self, bytes: &[u8]) -> bool {
        self.write_hook(bytes)
    }
}

pub type IoSlot = std::sync::Arc<std::sync::RwLock<Option<std::sync::Arc<dyn PipeIo>>>>;

pub trait ModuleResolver: Send + Sync {
    fn module_base(&self, module: &[u16]) -> Option<usize>;

    fn function_address(&self, module: &[u16], function: &[u8]) -> Option<usize>;
}

#[cfg(windows)]
pub struct WinModuleResolver;

#[cfg(windows)]
fn module_handle(module: &[u16]) -> windows_sys::Win32::Foundation::HMODULE {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    let name = nul_terminated_u16(module);
    if name.is_empty() {
        return unsafe { GetModuleHandleW(std::ptr::null()) };
    }
    let mut name = name.to_vec();
    name.push(0);
    unsafe { GetModuleHandleW(name.as_ptr()) }
}

#[cfg(windows)]
impl ModuleResolver for WinModuleResolver {
    fn module_base(&self, module: &[u16]) -> Option<usize> {
        let handle = module_handle(module);
        if handle.is_null() {
            None
        } else {
            Some(handle as usize)
        }
    }

    fn function_address(&self, module: &[u16], function: &[u8]) -> Option<usize> {
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
        let module = module_handle(module);
        if module.is_null() {
            return None;
        }
        let function = nul_terminated_u8(function);
        let proc = match parse_ordinal(function) {
            Some(ordinal) => unsafe { GetProcAddress(module, ordinal as usize as *const u8) },
            None => {
                let mut name = function.to_vec();
                name.push(0);
                unsafe { GetProcAddress(module, name.as_ptr()) }
            }
        };

        proc.map(|function| function as usize)
    }
}

pub(crate) fn parse_ordinal(bytes: &[u8]) -> Option<u16> {
    let mut iter = bytes
        .iter()
        .copied()
        .skip_while(|byte| byte.is_ascii_whitespace());
    let mut value: i64 = 0;
    let mut digits = 0usize;
    let mut negative = false;
    match iter.next() {
        Some(b'-') => negative = true,
        Some(b'+') => {}
        Some(byte) if byte.is_ascii_digit() => {
            value = i64::from(byte - b'0');
            digits = 1;
        }
        _ => return None,
    }
    for byte in iter {
        if !byte.is_ascii_digit() {
            break;
        }
        digits += 1;
        if digits > 10 {
            return None;
        }
        value = value * 10 + i64::from(byte - b'0');
    }
    if digits == 0 {
        return None;
    }
    if negative || value > u16::MAX as i64 {
        return None;
    }
    Some(value as u16)
}

pub(crate) fn nul_terminated_u16(slice: &[u16]) -> &[u16] {
    &slice[..slice
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(slice.len())]
}

pub(crate) fn nul_terminated_u8(slice: &[u8]) -> &[u8] {
    &slice[..slice
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(slice.len())]
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HostHookError {
    #[error("CSHARP_STRING (mono/il2cpp) hooks are not ported")]
    CSharpString,

    #[error("JIT hooks ({0:?}) are not ported")]
    EmulatorJit(JitType),

    #[error("host-supplied filter_fun/text_fun pointers are not callable")]
    ForeignCallbacks,

    #[error("host-supplied embed_fun/embed_hook_font pointers are not callable")]
    EmbedCallbacks,

    #[error("host-supplied stack offset is out of range")]
    InvalidStackOffset,
}

const MAX_HOST_STACK_OFFSET: i32 = 0x1000;

fn valid_host_stack_offset(offset: i32) -> bool {
    offset <= MAX_HOST_STACK_OFFSET
}

fn valid_host_length_offset(word_offset: i32) -> bool {
    if word_offset < 0 {
        Register::from_reg_word_offset(word_offset).is_some()
    } else {
        valid_host_stack_offset(word_offset)
    }
}

pub fn raw_hook_to_config(raw: &RawHookParam) -> Result<HookConfig, HostHookError> {
    let flags = HookType::from_bits_truncate(raw.hook_type);
    if raw.jittype != JitType::PC {
        return Err(HostHookError::EmulatorJit(raw.jittype));
    }
    if flags.contains(HookType::CSHARP_STRING) {
        return Err(HostHookError::CSharpString);
    }

    if raw.filter_fun != 0 || raw.text_fun != 0 {
        return Err(HostHookError::ForeignCallbacks);
    }
    if raw.embed_fun != 0 || raw.embed_hook_font != 0 {
        return Err(HostHookError::EmbedCallbacks);
    }

    if !flags.contains(HookType::DIRECT_READ)
        && (raw.offset >= 0 && !valid_host_stack_offset(raw.offset)
            || flags.contains(HookType::USING_SPLIT)
                && raw.split >= 0
                && !valid_host_stack_offset(raw.split))
    {
        return Err(HostHookError::InvalidStackOffset);
    }
    if flags.contains(HookType::USING_STRING) && !valid_host_length_offset(raw.length_offset as i32)
    {
        return Err(HostHookError::InvalidStackOffset);
    }

    let encoding = if flags.contains(HookType::CODEC_UTF8) {
        SourceEncoding::Utf8
    } else if flags.contains(HookType::CODEC_UTF16) {
        SourceEncoding::Utf16
    } else if flags.contains(HookType::CODEC_UTF32) {
        SourceEncoding::Utf32
    } else {
        SourceEncoding::Ansi {
            codepage: raw.codepage,
        }
    };

    let single_char = !flags.contains(HookType::DIRECT_READ)
        && (flags.contains(HookType::USING_CHAR) || !flags.contains(HookType::USING_STRING));
    let read = if single_char {
        TextReadOptions {
            mode: TextReadMode::SingleChar,
            invalid: crate::text::InvalidEncodingPolicy::Reject,
        }
    } else {
        TextReadOptions::null_terminated(TEXT_BUFFER_SIZE)
    };

    Ok(HookConfig {
        architecture: Architecture::host(),

        name: leaked_hook_name(raw),
        hook_type: flags,
        extraction: ExtractionSpec {
            source: if flags.contains(HookType::DIRECT_READ) {
                ExtractionSource::DirectRead
            } else {
                source_from_offset(raw.offset)
            },
            encoding,
            read,
            indirect: if flags.contains(HookType::DATA_INDIRECT) {
                Indirection::Indirect { index: raw.index }
            } else {
                Indirection::Direct
            },
            length_offset: std::num::NonZeroI16::new(raw.length_offset),
            padding: raw.padding,
        },
        split: if flags.contains(HookType::USING_SPLIT) {
            Some(SplitSpec {
                source: source_from_offset(raw.split),
                indirect: flags
                    .contains(HookType::SPLIT_INDIRECT)
                    .then_some(raw.split_index),
            })
        } else {
            None
        },
        filter: None,
        text_fun: None,

        line_separator: &[],
    })
}

fn source_from_offset(offset: i32) -> ExtractionSource {
    if offset < 0 {
        Register::from_reg_offset(offset).map_or(
            ExtractionSource::BaseOffset(offset),
            ExtractionSource::Register,
        )
    } else {
        stack_slot_from_offset(offset)
    }
}

#[cfg(target_arch = "x86_64")]
fn stack_slot_from_offset(offset: i32) -> ExtractionSource {
    if offset % 8 == 0 {
        ExtractionSource::Stack(StackSlot::X64(X64StackSlot((offset / 8) as usize)))
    } else {
        ExtractionSource::BaseOffset(offset)
    }
}

#[cfg(target_arch = "x86")]
fn stack_slot_from_offset(offset: i32) -> ExtractionSource {
    if offset % 4 == 0 {
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot((offset / 4) as usize)))
    } else {
        ExtractionSource::BaseOffset(offset)
    }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn stack_slot_from_offset(offset: i32) -> ExtractionSource {
    ExtractionSource::BaseOffset(offset)
}

fn leaked_hook_name(raw: &RawHookParam) -> &'static str {
    let name = raw.name.split(|&byte| byte == 0).next().unwrap_or(&[]);
    Box::leak(String::from_utf8_lossy(name).into_owned().into_boxed_str())
}

pub fn resolve_hook_address(raw: &RawHookParam, modules: &dyn ModuleResolver) -> Option<usize> {
    let flags = HookType::from_bits_truncate(raw.hook_type);
    let mut address = raw.address;
    if flags.contains(HookType::MODULE_OFFSET) {
        if flags.contains(HookType::FUNCTION_OFFSET) {
            let function = modules.function_address(&raw.module, &raw.function)? as u64;
            address = address.wrapping_add(function);
        } else {
            let base = modules.module_base(&raw.module)? as u64;
            address = address.wrapping_add(base);
        }
    }
    usize::try_from(address).ok()
}
