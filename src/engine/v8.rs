use super::config::{EmbedWrite, HookConfig};
use crate::params::{HookParam, HookType, JitType};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

pub const LUNAJSPATCH_SOURCE: &str = include_str!("lunajspatch.js");

static V8_UTF8_LENGTH: AtomicUsize = AtomicUsize::new(0);
static V8_WRITE_UTF8: AtomicUsize = AtomicUsize::new(0);
static V8_UTF8_LENGTH_ISOLATE: AtomicUsize = AtomicUsize::new(0);
static V8_WRITE_UTF8_ISOLATE: AtomicUsize = AtomicUsize::new(0);
static V8_GET_CURRENT_ISOLATE: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct V8StringRuntime {
    pub utf8_length: usize,
    pub write_utf8: usize,

    pub utf8_length_isolate: usize,
    pub write_utf8_isolate: usize,

    pub get_current_isolate: usize,
}

pub fn configure_v8_string_runtime(runtime: V8StringRuntime) {
    V8_UTF8_LENGTH.store(runtime.utf8_length, Ordering::Release);
    V8_WRITE_UTF8.store(runtime.write_utf8, Ordering::Release);
    V8_UTF8_LENGTH_ISOLATE.store(runtime.utf8_length_isolate, Ordering::Release);
    V8_WRITE_UTF8_ISOLATE.store(runtime.write_utf8_isolate, Ordering::Release);
    V8_GET_CURRENT_ISOLATE.store(runtime.get_current_isolate, Ordering::Release);
}

impl V8StringRuntime {
    fn load() -> Self {
        Self {
            utf8_length: V8_UTF8_LENGTH.load(Ordering::Acquire),
            write_utf8: V8_WRITE_UTF8.load(Ordering::Acquire),
            utf8_length_isolate: V8_UTF8_LENGTH_ISOLATE.load(Ordering::Acquire),
            write_utf8_isolate: V8_WRITE_UTF8_ISOLATE.load(Ordering::Acquire),
            get_current_isolate: V8_GET_CURRENT_ISOLATE.load(Ordering::Acquire),
        }
    }

    unsafe fn isolate_pair(&self) -> Option<(usize, usize, usize)> {
        if self.utf8_length_isolate == 0
            || self.write_utf8_isolate == 0
            || self.get_current_isolate == 0
        {
            return None;
        }
        let isolate = unsafe { v8_isolate_get_current(self.get_current_isolate) };
        (isolate != 0).then_some((isolate, self.utf8_length_isolate, self.write_utf8_isolate))
    }

    unsafe fn read_utf8(&self, string: usize) -> Option<Vec<u8>> {
        const MAX_BYTES: i32 = 16 * 1024 * 1024;
        unsafe {
            let (length, mut write) = match self.isolate_pair() {
                Some((isolate, utf8_length, write_utf8)) => (
                    v8_utf8_length_isolate(utf8_length, string, isolate),
                    Writer::WithIsolate {
                        address: write_utf8,
                        isolate,
                    },
                ),
                None => {
                    if self.utf8_length == 0 || self.write_utf8 == 0 {
                        return None;
                    }
                    (
                        v8_utf8_length(self.utf8_length, string),
                        Writer::Plain {
                            address: self.write_utf8,
                        },
                    )
                }
            };
            if length <= 0 || length > MAX_BYTES {
                return None;
            }
            let capacity_with_nul = length + 1;
            let mut bytes = vec![0i8; capacity_with_nul as usize];
            let mut char_count = 0i32;
            let copied_bytes = write.write(
                string,
                bytes.as_mut_ptr(),
                capacity_with_nul,
                &raw mut char_count,
            );
            if copied_bytes <= 0 {
                return None;
            }
            let mut end = (copied_bytes as usize).min(bytes.len());
            if bytes[end - 1] == 0 {
                end -= 1;
            }
            if end == 0 {
                return None;
            }
            Some(bytes[..end].iter().map(|&byte| byte as u8).collect())
        }
    }
}

enum Writer {
    Plain { address: usize },
    WithIsolate { address: usize, isolate: usize },
}

impl Writer {
    unsafe fn write(
        &mut self,
        string: usize,
        buffer: *mut i8,
        capacity: i32,
        characters: *mut i32,
    ) -> i32 {
        unsafe {
            match *self {
                Writer::Plain { address } => {
                    v8_write_utf8(address, string, buffer, capacity, characters, 0)
                }
                Writer::WithIsolate { address, isolate } => {
                    v8_write_utf8_isolate(address, string, isolate, buffer, capacity, characters, 0)
                }
            }
        }
    }
}

#[cfg(target_arch = "x86")]
const UNUSED_EDX: usize = 0;

pub unsafe fn v8_get_current_context(address: usize, isolate: usize) -> usize {
    let mut context = 0usize;
    #[cfg(target_arch = "x86")]
    unsafe {
        let call: unsafe extern "fastcall" fn(usize, usize, *mut usize) =
            std::mem::transmute(address);
        call(isolate, UNUSED_EDX, &raw mut context);
    }
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        let call: unsafe extern "C" fn(usize, *mut usize) = std::mem::transmute(address);
        call(isolate, &raw mut context);
    }
    context
}

pub unsafe fn v8_script_run_local(address: usize, script: usize) -> usize {
    let mut result = 0usize;
    #[cfg(target_arch = "x86")]
    unsafe {
        let call: unsafe extern "fastcall" fn(usize, usize, *mut usize) =
            std::mem::transmute(address);
        call(script, UNUSED_EDX, &raw mut result);
    }
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        let call: unsafe extern "C" fn(usize, *mut usize) = std::mem::transmute(address);
        call(script, &raw mut result);
    }
    result
}

pub unsafe fn v8_script_run_maybe(address: usize, script: usize, context: usize) -> usize {
    let mut result = 0usize;
    #[cfg(target_arch = "x86")]
    unsafe {
        let call: unsafe extern "fastcall" fn(usize, usize, *mut usize, usize) =
            std::mem::transmute(address);
        call(script, UNUSED_EDX, &raw mut result, context);
    }
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        let call: unsafe extern "C" fn(usize, *mut usize, usize) = std::mem::transmute(address);
        call(script, &raw mut result, context);
    }
    result
}

unsafe fn v8_utf8_length(address: usize, string: usize) -> i32 {
    #[cfg(target_arch = "x86")]
    unsafe {
        let call: unsafe extern "fastcall" fn(usize, usize) -> i32 = std::mem::transmute(address);
        call(string, UNUSED_EDX)
    }
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        let call: unsafe extern "C" fn(usize) -> i32 = std::mem::transmute(address);
        call(string)
    }
}

unsafe fn v8_utf8_length_isolate(address: usize, string: usize, isolate: usize) -> i32 {
    #[cfg(target_arch = "x86")]
    unsafe {
        let call: unsafe extern "fastcall" fn(usize, usize, usize) -> i32 =
            std::mem::transmute(address);
        call(string, UNUSED_EDX, isolate)
    }
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        let call: unsafe extern "C" fn(usize, usize) -> i32 = std::mem::transmute(address);
        call(string, isolate)
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn v8_write_utf8_isolate(
    address: usize,
    string: usize,
    isolate: usize,
    buffer: *mut i8,
    length: i32,
    written: *mut i32,
    options: i32,
) -> i32 {
    #[cfg(target_arch = "x86")]
    unsafe {
        let call: unsafe extern "fastcall" fn(
            usize,
            usize,
            usize,
            *mut i8,
            i32,
            *mut i32,
            i32,
        ) -> i32 = std::mem::transmute(address);
        call(
            string, UNUSED_EDX, isolate, buffer, length, written, options,
        )
    }
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        let call: unsafe extern "C" fn(usize, usize, *mut i8, i32, *mut i32, i32) -> i32 =
            std::mem::transmute(address);
        call(string, isolate, buffer, length, written, options)
    }
}

unsafe fn v8_isolate_get_current(address: usize) -> usize {
    unsafe {
        let call: unsafe extern "C" fn() -> usize = std::mem::transmute(address);
        call()
    }
}

unsafe fn v8_write_utf8(
    address: usize,
    string: usize,
    buffer: *mut i8,
    length: i32,
    written: *mut i32,
    options: i32,
) -> i32 {
    #[cfg(target_arch = "x86")]
    unsafe {
        let call: unsafe extern "fastcall" fn(usize, usize, *mut i8, i32, *mut i32, i32) -> i32 =
            std::mem::transmute(address);
        call(string, UNUSED_EDX, buffer, length, written, options)
    }
    #[cfg(not(target_arch = "x86"))]
    unsafe {
        let call: unsafe extern "C" fn(usize, *mut i8, i32, *mut i32, i32) -> i32 =
            std::mem::transmute(address);
        call(string, buffer, length, written, options)
    }
}

pub fn v8_string_text_fun(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut crate::filters::FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    let object = context.rcx;
    #[cfg(target_arch = "x86")]
    let object = context.ecx;
    if object == 0 {
        return;
    }
    if let Some(bytes) = unsafe { V8StringRuntime::load().read_utf8(object) } {
        buffer.assign_vec(bytes);
    }
}

pub const MAGIC_SEND_A: &[u8] = b"\x01LUNAFROMJS\x01";

pub const MAGIC_RECV_A: &[u8] = b"\x01LUNAFROMHOST\x01";

#[unsafe(no_mangle)]
pub extern "C" fn luna_content_bypass(text: *const u16) -> *const u16 {
    text
}

pub fn magic_send_w() -> Vec<u16> {
    MAGIC_SEND_A.iter().map(|&b| b as u16).collect()
}

pub fn magic_recv_w() -> Vec<u16> {
    MAGIC_RECV_A.iter().map(|&b| b as u16).collect()
}

pub const V8_MODULE_CANDIDATES: [&str; 3] = ["", "node.dll", "nw.dll"];

pub const X86_NAMES: V8MangledNames = V8MangledNames {
    request_interrupt: "?RequestInterrupt@Isolate@v8@@QAEXP6AXPAV12@PAX@Z1@Z",
    new_from_utf8_maybelocal: "?NewFromUtf8@String@v8@@SA?AV?$MaybeLocal@VString@v8@@@2@PAVIsolate@2@PBDW4NewStringType@2@H@Z",
    new_from_utf8_local: "?NewFromUtf8@String@v8@@SA?AV?$Local@VString@v8@@@2@PAVIsolate@2@PBDW4NewStringType@12@H@Z",
    get_current_context: "?GetCurrentContext@Isolate@v8@@QAE?AV?$Local@VContext@v8@@@2@XZ",
    compile_local: [
        "?Compile@Script@v8@@SA?AV?$Local@VScript@v8@@@2@V?$Handle@VString@v8@@@2@PAVScriptOrigin@2@@Z",
        "?Compile@Script@v8@@SA?AV?$Local@VScript@v8@@@2@V?$Local@VString@v8@@@2@PAVScriptOrigin@2@@Z",
        "?Compile@Script@v8@@SA?AV?$Local@VScript@v8@@@2@V?$Handle@VString@v8@@@2@PAVScriptOrigin@2@PAVScriptData@2@0@Z",
    ],
    run_local: "?Run@Script@v8@@QAE?AV?$Local@VValue@v8@@@2@XZ",
    compile_maybelocal: "?Compile@Script@v8@@SA?AV?$MaybeLocal@VScript@v8@@@2@V?$Local@VContext@v8@@@2@V?$Local@VString@v8@@@2@PAVScriptOrigin@2@@Z",
    run_maybelocal: "?Run@Script@v8@@QAE?AV?$MaybeLocal@VValue@v8@@@2@V?$Local@VContext@v8@@@2@@Z",
};

pub const X64_NAMES: V8MangledNames = V8MangledNames {
    request_interrupt: "?RequestInterrupt@Isolate@v8@@QEAAXP6AXPEAV12@PEAX@Z1@Z",
    new_from_utf8_maybelocal: "?NewFromUtf8@String@v8@@SA?AV?$MaybeLocal@VString@v8@@@2@PEAVIsolate@2@PEBDW4NewStringType@2@H@Z",
    new_from_utf8_local: "?NewFromUtf8@String@v8@@SA?AV?$Local@VString@v8@@@2@PEAVIsolate@2@PEBDW4NewStringType@12@H@Z",
    get_current_context: "?GetCurrentContext@Isolate@v8@@QEAA?AV?$Local@VContext@v8@@@2@XZ",
    compile_local: [
        "?Compile@Script@v8@@SA?AV?$Local@VScript@v8@@@2@V?$Handle@VString@v8@@@2@PEAVScriptOrigin@2@@Z",
        "?Compile@Script@v8@@SA?AV?$Local@VScript@v8@@@2@V?$Handle@VString@v8@@@2@PEAVScriptOrigin@2@@Z",
        "?Compile@Script@v8@@SA?AV?$Local@VScript@v8@@@2@V?$Handle@VString@v8@@@2@PEAVScriptOrigin@2@@Z",
    ],
    run_local: "?Run@Script@v8@@QEAA?AV?$Local@VValue@v8@@@2@XZ",
    compile_maybelocal: "?Compile@Script@v8@@SA?AV?$MaybeLocal@VScript@v8@@@2@V?$Local@VContext@v8@@@2@V?$Local@VString@v8@@@2@PEAVScriptOrigin@2@@Z",
    run_maybelocal: "?Run@Script@v8@@QAE?AV?$MaybeLocal@VValue@v8@@@2@V?$Local@VContext@v8@@@2@@Z",
};

#[derive(Clone, Copy)]
pub struct V8MangledNames {
    pub request_interrupt: &'static str,
    pub new_from_utf8_maybelocal: &'static str,
    pub new_from_utf8_local: &'static str,
    pub get_current_context: &'static str,

    pub compile_local: [&'static str; 3],
    pub run_local: &'static str,
    pub compile_maybelocal: &'static str,
    pub run_maybelocal: &'static str,
}

pub fn v8_names(architecture: crate::engine::Architecture) -> &'static V8MangledNames {
    match architecture {
        crate::engine::Architecture::X64 => &X64_NAMES,
        crate::engine::Architecture::X86 => &X86_NAMES,
    }
}

#[derive(Clone, Copy)]
pub struct StringAccessorNames {
    pub length: &'static str,
    pub write_utf8: &'static str,
    pub utf8_length: &'static str,
    pub write_utf8_isolate: &'static str,
    pub utf8_length_isolate: &'static str,
    pub write: &'static str,
    pub write_isolate: &'static str,
}

pub const X86_STRING_NAMES: StringAccessorNames = StringAccessorNames {
    length: "?Length@String@v8@@QBEHXZ",
    write_utf8: "?WriteUtf8@String@v8@@QBEHPADHPAHH@Z",
    utf8_length: "?Utf8Length@String@v8@@QBEHXZ",
    write_utf8_isolate: "?WriteUtf8@String@v8@@QBEHPAVIsolate@2@PADHPAHH@Z",
    utf8_length_isolate: "?Utf8Length@String@v8@@QBEHPAVIsolate@2@@Z",
    write: "?Write@String@v8@@QBEHPAGHHH@Z",
    write_isolate: "?Write@String@v8@@QBEHPAVIsolate@2@PAGHHH@Z",
};

pub const X64_STRING_NAMES: StringAccessorNames = StringAccessorNames {
    length: "?Length@String@v8@@QEBAHXZ",
    write_utf8: "?WriteUtf8@String@v8@@QEBAHPEADHPEAHH@Z",
    utf8_length: "?Utf8Length@String@v8@@QEBAHXZ",
    write_utf8_isolate: "?WriteUtf8@String@v8@@QEBAHPEAVIsolate@2@PEADHPEAHH@Z",
    utf8_length_isolate: "?Utf8Length@String@v8@@QEBAHPEAVIsolate@2@@Z",
    write: "?Write@String@v8@@QEBAHPEAGHHH@Z",
    write_isolate: "?Write@String@v8@@QEBAHPEAVIsolate@2@PEAGHHH@Z",
};

pub const X86_ISOLATE_GETTERS: [&str; 3] = [
    "?New@Number@v8@@SA?AV?$Local@VNumber@v8@@@2@PEAVIsolate@2@N@Z",
    "?New@Number@v8@@SA?AV?$Local@VNumber@v8@@@2@PAVIsolate@2@N@Z",
    "?NewFromUtf8@String@v8@@SA?AV?$Local@VString@v8@@@2@PAVIsolate@2@PBDW4NewStringType@12@H@Z",
];

pub const X64_ISOLATE_GETTERS: [&str; 5] = [
    "?New@Integer@v8@@SA?AV?$Local@VInteger@v8@@@2@PEAVIsolate@2@H@Z",
    "?New@Number@v8@@SA?AV?$Local@VNumber@v8@@@2@PEAVIsolate@2@N@Z",
    "?New@Number@v8@@SA?AV?$Local@VNumber@v8@@@2@PAVIsolate@2@N@Z",
    "?NewFromUtf8@String@v8@@SA?AV?$Local@VString@v8@@@2@PEAVIsolate@2@PEBDW4NewStringType@12@H@Z",
    "?Utf8Length@String@v8@@QEBAHPEAVIsolate@2@@Z",
];

pub fn isolate_getter_names(architecture: crate::engine::Architecture) -> &'static [&'static str] {
    match architecture {
        crate::engine::Architecture::X64 => &X64_ISOLATE_GETTERS,
        crate::engine::Architecture::X86 => &X86_ISOLATE_GETTERS,
    }
}

pub fn get_isolate_names(
    architecture: crate::engine::Architecture,
) -> (&'static str, &'static str) {
    match architecture {
        crate::engine::Architecture::X64 => (
            "?GetCurrent@Isolate@v8@@SAPEAV12@XZ",
            "?TryGetCurrent@Isolate@v8@@SAPEAV12@XZ",
        ),
        crate::engine::Architecture::X86 => (
            "?GetCurrent@Isolate@v8@@SAPAV12@XZ",
            "?TryGetCurrent@Isolate@v8@@SAPAV12@XZ",
        ),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NewFromUtf8Variant {
    Local,

    MaybeLocal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct V8FunctionSet {
    pub variant: NewFromUtf8Variant,
    pub request_interrupt: Option<usize>,
    pub new_from_utf8: usize,
    pub get_current_context: usize,

    pub compile: usize,
    pub run: usize,
}

#[derive(Clone, Debug)]
struct V8ScriptPlan {
    functions: V8FunctionSet,
    source: String,
}

static V8_SCRIPT_PLAN: LazyLock<Mutex<Option<V8ScriptPlan>>> = LazyLock::new(|| Mutex::new(None));

pub fn configure_v8_script_runtime(functions: V8FunctionSet, source: &str) {
    *V8_SCRIPT_PLAN.lock().expect("v8 script plan poisoned") = Some(V8ScriptPlan {
        functions,
        source: source.to_owned(),
    });
}

pub fn run_configured_v8_script(isolate: usize) -> bool {
    let Some(plan) = V8_SCRIPT_PLAN
        .lock()
        .expect("v8 script plan poisoned")
        .clone()
    else {
        return false;
    };
    let Ok(source) = std::ffi::CString::new(plan.source) else {
        return false;
    };
    if isolate == 0 {
        return false;
    }
    unsafe { run_v8_script(&plan.functions, isolate, &source) }
}

pub unsafe fn run_v8_script(
    functions: &V8FunctionSet,
    isolate: usize,
    source: &std::ffi::CStr,
) -> bool {
    unsafe {
        type NewFromUtf8 = unsafe extern "C" fn(*mut usize, usize, *const i8, i32, i32);
        type CompileLocal = unsafe extern "C" fn(*mut usize, usize, usize, usize, usize);
        type CompileMaybe = unsafe extern "C" fn(*mut usize, usize, usize, usize);
        let new_from_utf8: NewFromUtf8 = std::mem::transmute(functions.new_from_utf8);
        let context = v8_get_current_context(functions.get_current_context, isolate);
        if context == 0 {
            return false;
        }
        let mut string = 0usize;
        new_from_utf8(&raw mut string, isolate, source.as_ptr(), 1, -1);
        if string == 0 {
            return false;
        }
        let mut script = 0usize;
        match functions.variant {
            NewFromUtf8Variant::Local => {
                let compile: CompileLocal = std::mem::transmute(functions.compile);
                compile(&raw mut script, string, 0, 0, 0);
                if script == 0 {
                    return false;
                }
                v8_script_run_local(functions.run, script);
            }
            NewFromUtf8Variant::MaybeLocal => {
                let compile: CompileMaybe = std::mem::transmute(functions.compile);
                compile(&raw mut script, context, string, 0);
                if script == 0 {
                    return false;
                }
                v8_script_run_maybe(functions.run, script, context);
            }
        }
    }
    true
}

pub fn v8_isolate_getter_text_fun(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    _buffer: &mut crate::filters::FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86_64")]
    let isolate = context.rdx;
    #[cfg(target_arch = "x86")]
    let isolate = unsafe { context.read_stack_slot(2) }.unwrap_or(0);
    let _ = run_configured_v8_script(isolate);
}

fn v8_wide_argument_text(
    context: &crate::context::HookContext,
    argument: usize,
    clipboard_handle: bool,
    buffer: &mut crate::filters::FilterBuffer,
    split: &mut Option<usize>,
) {
    let pointer = if clipboard_handle {
        use windows_sys::Win32::System::Memory::GlobalLock;
        let handle = v8_argument(context, argument);
        if handle == 0 {
            0
        } else {
            unsafe { GlobalLock(handle as *mut core::ffi::c_void) as usize }
        }
    } else {
        v8_argument(context, argument)
    };
    if pointer == 0 {
        return;
    }
    let units = crate::engine::safe_read::wide_string(pointer, 16 * 1024);
    if let Some(parsed) = parse_before(&units) {
        *split = Some(parsed.split);
        buffer.assign_utf16(&parsed.payload);
        crate::embed::set_embed_able_override(parsed.embed_able);
    }
    #[cfg(windows)]
    if clipboard_handle {
        use windows_sys::Win32::System::Memory::GlobalUnlock;
        let handle = v8_argument(context, argument);
        if handle != 0 {
            unsafe {
                GlobalUnlock(handle as *mut core::ffi::c_void);
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn v8_argument(context: &crate::context::HookContext, argument: usize) -> usize {
    match argument {
        1 => context.rcx,
        2 => context.rdx,
        _ => 0,
    }
}

#[cfg(target_arch = "x86")]
fn v8_argument(context: &crate::context::HookContext, argument: usize) -> usize {
    unsafe { context.read_stack_slot(argument).unwrap_or(0) }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn v8_argument(_context: &crate::context::HookContext, _argument: usize) -> usize {
    0
}

pub fn v8_clipboard_text_fun(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut crate::filters::FilterBuffer,
    split: &mut Option<usize>,
) {
    v8_wide_argument_text(context, 2, true, buffer, split);
}

pub fn v8_content_bypass_text_fun(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut crate::filters::FilterBuffer,
    split: &mut Option<usize>,
) {
    v8_wide_argument_text(context, 1, false, buffer, split);
}

pub(crate) fn is_v8_clipboard_source(source: super::config::ExtractionSource) -> bool {
    use super::config::{ExtractionSource, Register, StackSlot, X86StackSlot};
    matches!(source, ExtractionSource::Register(Register::Rdx))
        || matches!(
            source,
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
        )
}

pub(crate) fn is_v8_content_bypass_source(source: super::config::ExtractionSource) -> bool {
    use super::config::{ExtractionSource, Register, StackSlot, X86StackSlot};
    matches!(source, ExtractionSource::Register(Register::Rcx))
        || matches!(
            source,
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
        )
}

fn v8_shared_font_settings() -> Option<(Vec<u16>, f32)> {
    let view = crate::dllmain::shared_mem_view();
    if view.is_null() {
        return None;
    }
    let shared = unsafe { &*view };
    let family = shared.font_family;
    let end = family
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(family.len());
    Some((family[..end].to_vec(), shared.font_size_relative))
}

pub(crate) fn v8_build_embed_frame(
    translated: &[u8],
    font_family: &[u16],
    font_size_relative: f32,
) -> Vec<u8> {
    let units = crate::engine::willplus_x86::translated_utf16(translated);
    let view = parse_after(&units, font_family, font_size_relative);
    crate::engine::willplus_x86::utf16_null_terminated_bytes(&view)
}

fn v8_embed_response_bytes(translated: &[u8]) -> Option<Vec<u8>> {
    let (font_family, font_size_relative) = v8_shared_font_settings()?;
    Some(v8_build_embed_frame(
        translated,
        &font_family,
        font_size_relative,
    ))
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn v8_content_bypass_write(
    _context: &crate::context::HookContext,
    bytes: Vec<u8>,
) -> Option<EmbedWrite> {
    use super::config::Register;
    Some(EmbedWrite::register(Register::Rcx, bytes))
}

#[cfg(target_arch = "x86")]
pub(crate) fn v8_content_bypass_write(
    context: &crate::context::HookContext,
    bytes: Vec<u8>,
) -> Option<EmbedWrite> {
    let slot = context.stack_slot_address(1)?;
    Some(EmbedWrite::memory(slot, bytes))
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
pub(crate) fn v8_content_bypass_write(
    _context: &crate::context::HookContext,
    _bytes: Vec<u8>,
) -> Option<EmbedWrite> {
    None
}

pub(crate) fn v8_content_bypass_embed_callback(
    _config: &HookConfig,
    context: &crate::context::HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let bytes = v8_embed_response_bytes(translated)?;
    v8_content_bypass_write(context, bytes)
}

#[cfg(windows)]
pub(crate) fn v8_global_alloc_copy(bytes: &[u8]) -> Option<usize> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
    };

    let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) };
    if handle.is_null() {
        return None;
    }
    let locked = unsafe { GlobalLock(handle) };
    if locked.is_null() {
        unsafe {
            GlobalFree(handle);
        }
        return None;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), locked.cast::<u8>(), bytes.len());
        GlobalUnlock(handle);
    }
    Some(handle as usize)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn v8_clipboard_write(
    _context: &crate::context::HookContext,
    handle: usize,
) -> Option<EmbedWrite> {
    use super::config::{EmbedOp, Register};
    Some(EmbedWrite {
        ops: vec![EmbedOp::RegisterValue {
            register: Register::Rdx,
            value: handle,
        }],
    })
}

#[cfg(target_arch = "x86")]
pub(crate) fn v8_clipboard_write(
    context: &crate::context::HookContext,
    handle: usize,
) -> Option<EmbedWrite> {
    let slot = context.stack_slot_address(2)?;
    Some(EmbedWrite::in_place(slot, handle.to_ne_bytes().to_vec()))
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
pub(crate) fn v8_clipboard_write(
    _context: &crate::context::HookContext,
    _handle: usize,
) -> Option<EmbedWrite> {
    None
}

#[cfg(windows)]
pub(crate) fn v8_clipboard_embed_callback(
    _config: &HookConfig,
    context: &crate::context::HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let bytes = v8_embed_response_bytes(translated)?;
    let handle = v8_global_alloc_copy(&bytes)?;
    v8_clipboard_write(context, handle)
}

#[cfg(not(windows))]
pub(crate) fn v8_clipboard_embed_callback(
    _config: &HookConfig,
    _context: &crate::context::HookContext,
    _translated: &[u8],
) -> Option<EmbedWrite> {
    None
}

pub fn init_v8_functions(
    names: &V8MangledNames,
    resolve: &dyn Fn(&str) -> Option<usize>,
) -> Option<V8FunctionSet> {
    let request_interrupt = resolve(names.request_interrupt);
    let new_from_utf8v2 = resolve(names.new_from_utf8_maybelocal);
    let get_current_context = resolve(names.get_current_context)?;
    if let Some(new_from_utf8) = resolve(names.new_from_utf8_local) {
        let compile = names.compile_local.iter().find_map(|name| resolve(name))?;
        let run = resolve(names.run_local)?;
        return Some(V8FunctionSet {
            variant: NewFromUtf8Variant::Local,
            request_interrupt,
            new_from_utf8,
            get_current_context,
            compile,
            run,
        });
    }
    if let Some(new_from_utf8) = new_from_utf8v2 {
        let compile = resolve(names.compile_maybelocal)?;
        let run = resolve(names.run_maybelocal)?;
        return Some(V8FunctionSet {
            variant: NewFromUtf8Variant::MaybeLocal,
            request_interrupt,
            new_from_utf8,
            get_current_context,
            compile,
            run,
        });
    }
    None
}

pub const PACKED_FILE_SIZE_LIMIT: i64 = 1024 * 1024 * 200;

pub fn is_packed_from_file_size(size: i64) -> bool {
    size > PACKED_FILE_SIZE_LIMIT
}

pub fn apply_patch_substitutions(
    patch_source: &str,
    is_packed: bool,
    use_clipboard: bool,
    http_port: i32,
) -> String {
    patch_source
        .replace("IS_PACKED", if is_packed { "1" } else { "0" })
        .replace("IS_USECLIPBOARD", if use_clipboard { "1" } else { "0" })
        .replace("INTERNAL_HTTP_PORT", &http_port.to_string())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterruptCallPlan {
    Local,

    MaybeLocal,
}

pub struct ParsedBefore {
    pub name: String,
    pub split: usize,
    pub embed_able: bool,
    pub payload: Vec<u16>,
}

pub fn parse_before(text: &[u16]) -> Option<ParsedBefore> {
    let magic = magic_send_w();
    if !text.starts_with(&magic) {
        return None;
    }
    let rest = &text[magic.len()..];
    let name_end = rest.iter().position(|&u| u == 0x03)?;
    let name = String::from_utf8_lossy(
        &rest[..name_end]
            .iter()
            .map(|&u| u as u8)
            .collect::<Vec<_>>(),
    )
    .into_owned();
    let rest = &rest[name_end + 1..];
    let split_end = rest.iter().position(|&u| u == 0x04)?;
    let split: usize = std::str::from_utf8(
        &rest[..split_end]
            .iter()
            .map(|&u| u as u8)
            .collect::<Vec<_>>(),
    )
    .ok()?
    .trim()
    .parse()
    .ok()?;
    let rest = &rest[split_end + 1..];
    let embed_end = rest.iter().position(|&u| u == 0x02)?;
    let embed_able: i32 = std::str::from_utf8(
        &rest[..embed_end]
            .iter()
            .map(|&u| u as u8)
            .collect::<Vec<_>>(),
    )
    .ok()?
    .trim()
    .parse()
    .ok()?;
    Some(ParsedBefore {
        name,
        split,
        embed_able: embed_able != 0,
        payload: rest[embed_end + 1..].to_vec(),
    })
}

pub fn apply_embed_able(flags: HookType, embed_able: bool) -> HookType {
    if embed_able {
        flags | HookType::EMBED_ABLE
    } else {
        flags & !HookType::EMBED_ABLE
    }
}

pub fn parse_after(view: &[u16], font_family: &[u16], font_size_relative: f32) -> Vec<u16> {
    let mut out = magic_recv_w();
    out.extend_from_slice(font_family);
    out.push(0x02);
    out.extend(format!("{font_size_relative:.6}").encode_utf16());
    out.push(0x03);
    out.extend_from_slice(view);
    out
}

pub fn string_filter_should_drop(bytes: &[u8]) -> bool {
    const CHECKS: [&[u8]; 5] = [
        MAGIC_SEND_A,
        MAGIC_RECV_A,
        b"http://",
        b"https://",
        b"\\\\?\\",
    ];
    CHECKS.iter().any(|needle| find_subslice(bytes, needle))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn strip_span_markup(bytes: &[u8]) -> Vec<u8> {
    let stripped = crate::stringutils::re_sub_bytes(bytes, "<span.*?>", "");
    crate::stringutils::re_sub_bytes(&stripped, "</span>", "")
}

pub fn use_clipboard(disable_marker_exists: bool) -> bool {
    !disable_marker_exists
}

pub fn use_inject_js(disable_marker_exists: bool) -> bool {
    !disable_marker_exists
}

static STRING_ACCESSOR_HOOKS: Mutex<Vec<usize>> = Mutex::new(Vec::new());

pub fn note_string_accessor_hook(address: usize) {
    if let Ok(mut hooks) = STRING_ACCESSOR_HOOKS.lock()
        && !hooks.contains(&address)
    {
        hooks.push(address);
    }
}

pub fn take_string_accessor_hooks() -> Vec<usize> {
    STRING_ACCESSOR_HOOKS
        .lock()
        .map(|mut hooks| std::mem::take(&mut *hooks))
        .unwrap_or_default()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V8HookKind {
    StringAccessor,

    IsolateGetter,

    Clipboard,

    ContentBypass,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V8HookRequest {
    pub kind: V8HookKind,
    pub name: &'static str,
    pub address: usize,
}

pub trait V8Host {
    fn architecture(&self) -> crate::engine::Architecture;

    fn resolve_export(&self, module: &str, function: &str) -> Option<usize>;

    fn module_filename(&self) -> Option<String>;

    fn module_file_size(&self) -> Option<i64>;

    fn file_exists(&self, path: &str) -> bool;

    fn font_family(&self) -> Vec<u16>;

    fn font_size_relative(&self) -> f32;

    fn http_port(&mut self) -> i32;

    fn js_patch_source(&self) -> String {
        LUNAJSPATCH_SOURCE.to_owned()
    }

    fn log(&self, message: &str);

    fn process_id(&self) -> u32;

    fn install_hook(&mut self, request: &V8HookRequest) -> bool;

    fn content_bypass_address(&self) -> Option<usize>;

    fn set_dont_detach(&mut self);

    fn run_interrupt_script(
        &mut self,
        functions: &V8FunctionSet,
        isolate: usize,
        script_source: &str,
    ) -> bool;

    fn call_get_current_isolate(&self, address: usize) -> Option<usize>;
}

pub fn v8_get_curr_isolate(host: &dyn V8Host, module: &str) -> Option<usize> {
    let (get_current, try_get_current) = get_isolate_names(host.architecture());
    let address = host
        .resolve_export(module, get_current)
        .or_else(|| host.resolve_export(module, try_get_current))?;
    host.call_get_current_isolate(address)
}

pub fn v8_run_script_isolate(
    functions: &V8FunctionSet,
    isolate: usize,
    script_source: &str,
    run: &mut dyn FnMut(&V8FunctionSet, usize, &str) -> bool,
) -> bool {
    if isolate == 0 {
        return false;
    }
    if functions.request_interrupt.is_some() {
        return run(functions, isolate, script_source);
    }
    run(functions, isolate, script_source)
}

fn known_module_exports(
    architecture: crate::engine::Architecture,
    names: &V8MangledNames,
    strings: &StringAccessorNames,
) -> Vec<&'static str> {
    let mut known = vec![
        strings.length,
        strings.write_utf8,
        strings.utf8_length,
        strings.write_utf8_isolate,
        strings.utf8_length_isolate,
        strings.write,
        strings.write_isolate,
        names.request_interrupt,
        names.new_from_utf8_maybelocal,
        names.new_from_utf8_local,
        names.get_current_context,
        names.run_local,
        names.compile_maybelocal,
        names.run_maybelocal,
    ];
    known.extend_from_slice(&names.compile_local);
    let (get_current, try_get_current) = get_isolate_names(architecture);
    known.extend([get_current, try_get_current]);
    known.extend_from_slice(isolate_getter_names(architecture));
    known
}

pub fn try_hook_v8(host: &mut dyn V8Host) -> bool {
    let names = v8_names(host.architecture());
    let strings = match host.architecture() {
        crate::engine::Architecture::X64 => &X64_STRING_NAMES,
        crate::engine::Architecture::X86 => &X86_STRING_NAMES,
    };
    let known = known_module_exports(host.architecture(), names, strings);
    for module in V8_MODULE_CANDIDATES {
        if !known
            .iter()
            .any(|name| host.resolve_export(module, name).is_some())
        {
            continue;
        }

        let mut string_succ = false;
        if host.resolve_export(module, strings.write_utf8).is_some()
            && host.resolve_export(module, strings.utf8_length).is_some()
        {
            for (name, address) in [
                (
                    "v8::String::Length",
                    host.resolve_export(module, strings.length),
                ),
                (
                    "v8::String::Write",
                    host.resolve_export(module, strings.write),
                ),
                (
                    "v8::String::Write::isolate",
                    host.resolve_export(module, strings.write_isolate),
                ),
            ] {
                if let Some(address) = address
                    && host.install_hook(&V8HookRequest {
                        kind: V8HookKind::StringAccessor,
                        name,
                        address,
                    })
                {
                    note_string_accessor_hook(address);
                    string_succ = true;
                }
            }
        }

        let inject_allowed = host
            .module_filename()
            .map(|exe| {
                let marker = std::path::Path::new(&exe).with_file_name("disable.V8.Script.Run");
                use_inject_js(host.file_exists(&marker.to_string_lossy()))
            })
            .unwrap_or(true);
        let func_succ = inject_allowed
            && init_v8_functions(names, &|name| host.resolve_export(module, name)).is_some();

        let mut succ = string_succ;
        if func_succ {
            let clipboard = host
                .module_filename()
                .map(|exe| {
                    let marker = std::path::Path::new(&exe).with_file_name("disable.clipboard");
                    use_clipboard(host.file_exists(&marker.to_string_lossy()))
                })
                .unwrap_or(true);

            let port = host.http_port();
            host.log(&format!("{} {port}", host.process_id()));

            if let Some(address) = host.content_bypass_address()
                && !host.install_hook(&V8HookRequest {
                    kind: V8HookKind::ContentBypass,
                    name: "nwjs/electron rpgmakermv/tyranoscript",
                    address,
                })
            {
                host.log(&format!("content bypass hook failed at {address:#x}"));
            }

            host.set_dont_detach();
            if clipboard
                && let Some(address) = host.resolve_export("user32.dll", "SetClipboardData")
            {
                succ |= host.install_hook(&V8HookRequest {
                    kind: V8HookKind::Clipboard,
                    name: "nwjs/electron rpgmakermv/tyranoscript",
                    address,
                });
            }

            succ |= v8_run_script(host, module, port, clipboard);
        }

        if string_succ || func_succ {
            return succ;
        }
    }
    false
}

pub fn v8_run_script(host: &mut dyn V8Host, module: &str, http_port: i32, clipboard: bool) -> bool {
    let names = v8_names(host.architecture());
    let functions = init_v8_functions(names, &|name| host.resolve_export(module, name));
    let Some(functions) = functions else {
        return false;
    };

    let is_packed = host
        .module_file_size()
        .is_some_and(is_packed_from_file_size);
    let patch = apply_patch_substitutions(&host.js_patch_source(), is_packed, clipboard, http_port);
    configure_v8_script_runtime(functions, &patch);
    if let Some(isolate) = v8_get_curr_isolate(host, module) {
        return v8_run_script_isolate(
            &functions,
            isolate,
            &patch,
            &mut |functions, isolate, src| host.run_interrupt_script(functions, isolate, src),
        );
    }

    let mut succ = false;
    for getter in isolate_getter_names(host.architecture()) {
        let Some(address) = host.resolve_export(module, getter) else {
            continue;
        };
        succ |= host.install_hook(&V8HookRequest {
            kind: V8HookKind::IsolateGetter,
            name: "isolategetter",
            address,
        });
    }
    succ
}

pub const V8_JIT_TYPE: JitType = JitType::PC;

#[cfg(test)]
#[path = "../../tests/unit/engine/v8.rs"]
mod tests;
