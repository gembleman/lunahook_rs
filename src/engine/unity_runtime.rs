use std::ffi::{CStr, CString};
use std::sync::{Mutex, OnceLock};

use super::mono::{MonoStringPtr, copy_c_string, parse_mono_string};
use crate::protocol::TEXT_BUFFER_SIZE;

macro_rules! extern_fn {
    ($addr:expr, $ty:ty) => {
        $addr.map(|addr| {
            #[allow(unused_unsafe)]
            let f = unsafe { std::mem::transmute::<usize, $ty>(addr) };
            f
        })
    };
}

struct AutoThread {
    detach: Option<extern "C" fn(usize)>,
    thread: usize,
}

impl Drop for AutoThread {
    fn drop(&mut self) {
        if self.thread != 0
            && let Some(detach) = self.detach
        {
            detach(self.thread);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MonoRuntimeApis {
    pub mono_get_root_domain: Option<usize>,
    pub mono_thread_attach: Option<usize>,
    pub mono_thread_detach: Option<usize>,
    pub mono_assembly_foreach: Option<usize>,
    pub mono_assembly_get_image: Option<usize>,
    pub mono_class_from_name: Option<usize>,
    pub mono_image_get_name: Option<usize>,
    pub mono_class_get_method_from_name: Option<usize>,
    pub mono_compile_method: Option<usize>,
    pub mono_domain_get: Option<usize>,
    pub mono_string_new_utf16: Option<usize>,
    pub mono_string_chars: Option<usize>,
    pub mono_string_length: Option<usize>,
}

impl MonoRuntimeApis {
    pub fn resolve(mut resolve: impl FnMut(&str) -> Option<usize>) -> Self {
        Self {
            mono_get_root_domain: resolve("mono_get_root_domain"),
            mono_thread_attach: resolve("mono_thread_attach"),
            mono_thread_detach: resolve("mono_thread_detach"),
            mono_assembly_foreach: resolve("mono_assembly_foreach"),
            mono_assembly_get_image: resolve("mono_assembly_get_image"),
            mono_class_from_name: resolve("mono_class_from_name"),
            mono_image_get_name: resolve("mono_image_get_name"),
            mono_class_get_method_from_name: resolve("mono_class_get_method_from_name"),
            mono_compile_method: resolve("mono_compile_method"),
            mono_domain_get: resolve("mono_domain_get"),
            mono_string_new_utf16: resolve("mono_string_new_utf16"),
            mono_string_chars: resolve("mono_string_chars"),
            mono_string_length: resolve("mono_string_length"),
        }
    }
}

fn mono_attach_thread(apis: &MonoRuntimeApis) -> Option<AutoThread> {
    let root_domain = extern_fn!(apis.mono_get_root_domain, extern "C" fn() -> usize)?();
    if root_domain == 0 {
        return None;
    }
    let attach = extern_fn!(apis.mono_thread_attach, extern "C" fn(usize) -> usize)?;
    let thread = attach(root_domain);
    if thread == 0 {
        return None;
    }
    let detach = extern_fn!(apis.mono_thread_detach, extern "C" fn(usize));
    Some(AutoThread { detach, thread })
}

fn mono_loop_images(foreach_addr: Option<usize>, get_image_addr: Option<usize>) -> Vec<usize> {
    let Some(foreach) = extern_fn!(
        foreach_addr,
        extern "C" fn(extern "C" fn(usize, *mut std::ffi::c_void), *mut std::ffi::c_void)
    ) else {
        return Vec::new();
    };
    let Some(get_image) = extern_fn!(get_image_addr, extern "C" fn(usize) -> usize) else {
        return Vec::new();
    };
    struct Collector {
        images: Vec<usize>,
        get_image: extern "C" fn(usize) -> usize,
    }
    extern "C" fn callback(assembly: usize, user_data: *mut std::ffi::c_void) {
        let collector = unsafe { &mut *(user_data as *mut Collector) };
        let image = (collector.get_image)(assembly);
        if image != 0 {
            collector.images.push(image);
        }
    }
    let mut collector = Collector {
        images: Vec::new(),
        get_image,
    };
    foreach(callback, &raw mut collector as *mut std::ffi::c_void);
    collector.images
}

fn mono_findklassby_ass_namespace(
    class_from_name: extern "C" fn(
        usize,
        *const std::ffi::c_char,
        *const std::ffi::c_char,
    ) -> usize,
    image_get_name: Option<extern "C" fn(usize) -> MonoStringPtr>,
    images: &[usize],
    dll: &str,
    namespace_c: &CStr,
    class_c: &CStr,
    strict: bool,
) -> Option<usize> {
    let mut last_match = None;
    for &image in images {
        let klass = class_from_name(image, namespace_c.as_ptr(), class_c.as_ptr());
        if klass == 0 {
            continue;
        }
        last_match = Some(klass);
        let Some(image_get_name) = image_get_name else {
            continue;
        };
        let Some(name) = (unsafe { copy_c_string(image_get_name(image)) }) else {
            continue;
        };
        if name == dll {
            return Some(klass);
        }
    }
    if strict { None } else { last_match }
}

fn mono_method_pointer_of_class(
    apis: &MonoRuntimeApis,
    klass: usize,
    method: &str,
    args_count: i32,
) -> Option<usize> {
    if klass == 0 {
        return None;
    }
    let get_method = extern_fn!(
        apis.mono_class_get_method_from_name,
        extern "C" fn(usize, *const std::ffi::c_char, i32) -> usize
    )?;
    let compile = extern_fn!(apis.mono_compile_method, extern "C" fn(usize) -> usize)?;
    let Ok(method_c) = CString::new(method) else {
        return None;
    };
    let mono_method = get_method(klass, method_c.as_ptr(), args_count);
    if mono_method == 0 {
        return None;
    }
    let ptr = compile(mono_method);
    (ptr != 0).then_some(ptr)
}

pub fn mono_get_method_pointer(
    apis: &MonoRuntimeApis,
    assembly: &str,
    namespace: &str,
    class: &str,
    method: &str,
    args_count: i32,
    strict: bool,
) -> Option<usize> {
    let _thread = mono_attach_thread(apis)?;
    let class_from_name = extern_fn!(
        apis.mono_class_from_name,
        extern "C" fn(usize, *const std::ffi::c_char, *const std::ffi::c_char) -> usize
    )?;
    let image_get_name = extern_fn!(
        apis.mono_image_get_name,
        extern "C" fn(usize) -> MonoStringPtr
    );
    let Ok(namespace_c) = CString::new(namespace) else {
        return None;
    };
    let Ok(class_c) = CString::new(class) else {
        return None;
    };
    let images = mono_loop_images(apis.mono_assembly_foreach, apis.mono_assembly_get_image);
    let klass = mono_findklassby_ass_namespace(
        class_from_name,
        image_get_name,
        &images,
        assembly,
        &namespace_c,
        &class_c,
        strict,
    );
    if let Some(klass) = klass {
        return mono_method_pointer_of_class(apis, klass, method, args_count);
    }
    None
}

pub fn mono_get_string(apis: &MonoRuntimeApis, ptr: usize) -> Option<Vec<u16>> {
    if ptr == 0 {
        return None;
    }
    let chars_fn = extern_fn!(apis.mono_string_chars, extern "C" fn(usize) -> *const u16)?;
    let length_fn = extern_fn!(apis.mono_string_length, extern "C" fn(usize) -> i32)?;
    let chars = chars_fn(ptr);
    let length = length_fn(ptr);
    if chars.is_null() || length <= 0 {
        return None;
    }
    let length = length as usize;
    if length > crate::protocol::TEXT_BUFFER_SIZE {
        return None;
    }
    let bytes = crate::engine::safe_read::bytes(chars as usize, length * 2)?;
    Some(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect(),
    )
}

pub fn mono_create_string(apis: &MonoRuntimeApis, units: &[u16]) -> Option<usize> {
    let domain_fn = extern_fn!(apis.mono_domain_get, extern "C" fn() -> usize)?;
    let domain = domain_fn();
    if domain == 0 {
        return None;
    }
    let new_utf16 = extern_fn!(
        apis.mono_string_new_utf16,
        extern "C" fn(usize, *const u16, i32) -> usize
    )?;
    let len = i32::try_from(units.len()).ok()?;
    let ptr = new_utf16(domain, units.as_ptr(), len);
    (ptr != 0).then_some(ptr)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Il2CppRuntimeApis {
    pub il2cpp_domain_get: Option<usize>,
    pub il2cpp_thread_attach: Option<usize>,
    pub il2cpp_thread_detach: Option<usize>,
    pub il2cpp_domain_assembly_open: Option<usize>,
    pub il2cpp_assembly_get_image: Option<usize>,
    pub il2cpp_class_from_name: Option<usize>,
    pub il2cpp_domain_get_assemblies: Option<usize>,
    pub il2cpp_class_for_each: Option<usize>,
    pub il2cpp_image_get_class_count: Option<usize>,
    pub il2cpp_image_get_class: Option<usize>,
    pub il2cpp_class_get_name: Option<usize>,
    pub il2cpp_class_get_namespace: Option<usize>,
    pub il2cpp_class_get_method_from_name: Option<usize>,
    pub il2cpp_string_new_utf16: Option<usize>,
    pub il2cpp_string_chars: Option<usize>,
    pub il2cpp_string_length: Option<usize>,
}

impl Il2CppRuntimeApis {
    pub fn resolve(mut resolve: impl FnMut(&str) -> Option<usize>) -> Self {
        Self {
            il2cpp_domain_get: resolve("il2cpp_domain_get"),
            il2cpp_thread_attach: resolve("il2cpp_thread_attach"),
            il2cpp_thread_detach: resolve("il2cpp_thread_detach"),
            il2cpp_domain_assembly_open: resolve("il2cpp_domain_assembly_open"),
            il2cpp_assembly_get_image: resolve("il2cpp_assembly_get_image"),
            il2cpp_class_from_name: resolve("il2cpp_class_from_name"),
            il2cpp_domain_get_assemblies: resolve("il2cpp_domain_get_assemblies"),
            il2cpp_class_for_each: resolve("il2cpp_class_for_each"),
            il2cpp_image_get_class_count: resolve("il2cpp_image_get_class_count"),
            il2cpp_image_get_class: resolve("il2cpp_image_get_class"),
            il2cpp_class_get_name: resolve("il2cpp_class_get_name"),
            il2cpp_class_get_namespace: resolve("il2cpp_class_get_namespace"),
            il2cpp_class_get_method_from_name: resolve("il2cpp_class_get_method_from_name"),
            il2cpp_string_new_utf16: resolve("il2cpp_string_new_utf16"),
            il2cpp_string_chars: resolve("il2cpp_string_chars"),
            il2cpp_string_length: resolve("il2cpp_string_length"),
        }
    }
}

fn il2cpp_attach_thread(apis: &Il2CppRuntimeApis) -> Option<AutoThread> {
    let domain_get = extern_fn!(apis.il2cpp_domain_get, extern "C" fn() -> usize)?;
    let domain = domain_get();
    if domain == 0 {
        return None;
    }
    let attach = extern_fn!(apis.il2cpp_thread_attach, extern "C" fn(usize) -> usize)?;
    let thread = attach(domain);
    if thread == 0 {
        return None;
    }
    let detach = extern_fn!(apis.il2cpp_thread_detach, extern "C" fn(usize));
    Some(AutoThread { detach, thread })
}

fn il2cpp_class_by_assembly(
    apis: &Il2CppRuntimeApis,
    domain: usize,
    assembly_name: &str,
    namespace_c: &CStr,
    class_c: &CStr,
    strict: bool,
) -> Option<usize> {
    let class_from_name = extern_fn!(
        apis.il2cpp_class_from_name,
        extern "C" fn(usize, *const std::ffi::c_char, *const std::ffi::c_char) -> usize
    )?;

    if let Some(open) = extern_fn!(
        apis.il2cpp_domain_assembly_open,
        extern "C" fn(usize, *const std::ffi::c_char) -> usize
    ) && let Some(get_image) = extern_fn!(
        apis.il2cpp_assembly_get_image,
        extern "C" fn(usize) -> usize
    ) && let Ok(assembly_name_c) = CString::new(assembly_name)
    {
        let assembly = open(domain, assembly_name_c.as_ptr());
        if assembly != 0 {
            let image = get_image(assembly);
            if image != 0 {
                let klass = class_from_name(image, namespace_c.as_ptr(), class_c.as_ptr());
                if klass != 0 {
                    return Some(klass);
                }
            }
        }
    }
    if strict {
        return None;
    }

    let get_image = extern_fn!(
        apis.il2cpp_assembly_get_image,
        extern "C" fn(usize) -> usize
    )?;
    let get_assemblies = extern_fn!(
        apis.il2cpp_domain_get_assemblies,
        extern "C" fn(usize, *mut usize) -> *mut usize
    )?;
    let mut count = 0usize;
    let assemblies = get_assemblies(domain, &raw mut count);
    if assemblies.is_null() {
        return None;
    }
    for i in 0..count {
        let assembly = unsafe { *assemblies.add(i) };
        let image = get_image(assembly);
        if image == 0 {
            continue;
        }
        let klass = class_from_name(image, namespace_c.as_ptr(), class_c.as_ptr());
        if klass != 0 {
            return Some(klass);
        }
    }
    None
}

fn il2cpp_loop_classes(apis: &Il2CppRuntimeApis, domain: usize) -> Vec<usize> {
    let mut klasses = Vec::new();
    if let Some(for_each) = extern_fn!(
        apis.il2cpp_class_for_each,
        extern "C" fn(extern "C" fn(usize, *mut std::ffi::c_void), *mut std::ffi::c_void)
    ) {
        extern "C" fn push(klass: usize, user_data: *mut std::ffi::c_void) {
            let out = unsafe { &mut *(user_data as *mut Vec<usize>) };
            out.push(klass);
        }
        for_each(push, &raw mut klasses as *mut std::ffi::c_void);
    }
    if !klasses.is_empty() {
        return klasses;
    }

    let (Some(get_assemblies), Some(get_image), Some(class_count), Some(image_class)) = (
        extern_fn!(
            apis.il2cpp_domain_get_assemblies,
            extern "C" fn(usize, *mut usize) -> *mut usize
        ),
        extern_fn!(
            apis.il2cpp_assembly_get_image,
            extern "C" fn(usize) -> usize
        ),
        extern_fn!(
            apis.il2cpp_image_get_class_count,
            extern "C" fn(usize) -> usize
        ),
        extern_fn!(
            apis.il2cpp_image_get_class,
            extern "C" fn(usize, usize) -> usize
        ),
    ) else {
        return klasses;
    };
    let mut count = 0usize;
    let assemblies = get_assemblies(domain, &raw mut count);
    if assemblies.is_null() {
        return klasses;
    }
    for i in 0..count {
        let assembly = unsafe { *assemblies.add(i) };
        let image = get_image(assembly);
        if image == 0 {
            continue;
        }
        let total = class_count(image);
        for ci in 0..total {
            let klass = image_class(image, ci);
            if klass != 0 {
                klasses.push(klass);
            }
        }
    }
    klasses
}

fn il2cpp_class_by_name(
    apis: &Il2CppRuntimeApis,
    domain: usize,
    namespace: &str,
    class: &str,
) -> Vec<usize> {
    let Some(get_name) = extern_fn!(
        apis.il2cpp_class_get_name,
        extern "C" fn(usize) -> MonoStringPtr
    ) else {
        return Vec::new();
    };
    let get_namespace = extern_fn!(
        apis.il2cpp_class_get_namespace,
        extern "C" fn(usize) -> MonoStringPtr
    );
    let mut maybes = Vec::new();
    for klass in il2cpp_loop_classes(apis, domain) {
        let Some(name) = (unsafe { copy_c_string(get_name(klass)) }) else {
            continue;
        };
        if name != class {
            continue;
        }
        maybes.push(klass);
        let Some(get_namespace) = get_namespace else {
            continue;
        };
        let Some(namespacename) = (unsafe { copy_c_string(get_namespace(klass)) }) else {
            continue;
        };
        if !namespace.is_empty() && namespacename == namespace {
            return vec![klass];
        }
    }
    maybes
}

fn il2cpp_method_pointer_of_class(
    apis: &Il2CppRuntimeApis,
    klass: usize,
    method: &str,
    args_count: i32,
) -> Option<usize> {
    if klass == 0 {
        return None;
    }
    let get_method = extern_fn!(
        apis.il2cpp_class_get_method_from_name,
        extern "C" fn(usize, *const std::ffi::c_char, i32) -> usize
    )?;
    let Ok(method_c) = CString::new(method) else {
        return None;
    };
    let method_info = get_method(klass, method_c.as_ptr(), args_count);
    if method_info == 0 {
        return None;
    }
    let method_pointer = unsafe { *(method_info as *const usize) };
    (method_pointer != 0).then_some(method_pointer)
}

pub fn il2cpp_get_method_pointer(
    apis: &Il2CppRuntimeApis,
    assembly: &str,
    namespace: &str,
    class: &str,
    method: &str,
    args_count: i32,
    strict: bool,
) -> Option<usize> {
    let _thread = il2cpp_attach_thread(apis)?;
    let domain_get = extern_fn!(apis.il2cpp_domain_get, extern "C" fn() -> usize)?;
    let domain = domain_get();
    if domain == 0 {
        return None;
    }
    let Ok(namespace_c) = CString::new(namespace) else {
        return None;
    };
    let Ok(class_c) = CString::new(class) else {
        return None;
    };

    let klass = il2cpp_class_by_assembly(apis, domain, assembly, &namespace_c, &class_c, strict);
    if let Some(klass) = klass {
        return il2cpp_method_pointer_of_class(apis, klass, method, args_count);
    }
    if strict {
        return None;
    }
    for klass in il2cpp_class_by_name(apis, domain, namespace, class) {
        if let Some(ptr) = il2cpp_method_pointer_of_class(apis, klass, method, args_count) {
            return Some(ptr);
        }
    }
    None
}

pub fn il2cpp_get_string(apis: &Il2CppRuntimeApis, ptr: usize) -> Option<Vec<u16>> {
    if ptr == 0 {
        return None;
    }
    let chars_fn = extern_fn!(apis.il2cpp_string_chars, extern "C" fn(usize) -> *const u16)?;
    let length_fn = extern_fn!(apis.il2cpp_string_length, extern "C" fn(usize) -> i32)?;
    let chars = chars_fn(ptr);
    let length = length_fn(ptr);
    if chars.is_null() || length <= 0 {
        return None;
    }
    let length = length as usize;
    if length > crate::protocol::TEXT_BUFFER_SIZE {
        return None;
    }
    let bytes = crate::engine::safe_read::bytes(chars as usize, length * 2)?;
    Some(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect(),
    )
}

pub fn il2cpp_create_string(apis: &Il2CppRuntimeApis, units: &[u16]) -> Option<usize> {
    let new_utf16 = extern_fn!(
        apis.il2cpp_string_new_utf16,
        extern "C" fn(*const u16, u32) -> usize
    )?;
    let len = u32::try_from(units.len()).ok()?;
    let ptr = new_utf16(units.as_ptr(), len);
    (ptr != 0).then_some(ptr)
}

#[derive(Clone, Copy, Debug)]
pub enum UnityRuntime {
    Mono(MonoRuntimeApis),
    Il2Cpp(Il2CppRuntimeApis),
}

impl UnityRuntime {
    pub fn get_method_pointer(
        &self,
        assembly: &str,
        namespace: &str,
        class: &str,
        method: &str,
        args_count: i32,
        strict: bool,
    ) -> Option<usize> {
        match self {
            Self::Mono(apis) => mono_get_method_pointer(
                apis, assembly, namespace, class, method, args_count, strict,
            ),
            Self::Il2Cpp(apis) => il2cpp_get_method_pointer(
                apis, assembly, namespace, class, method, args_count, strict,
            ),
        }
    }

    pub fn get_string(&self, ptr: usize) -> Option<Vec<u16>> {
        match self {
            Self::Mono(apis) => mono_get_string(apis, ptr),
            Self::Il2Cpp(apis) => il2cpp_get_string(apis, ptr),
        }
    }

    pub fn create_string(&self, units: &[u16]) -> Option<usize> {
        match self {
            Self::Mono(apis) => mono_create_string(apis, units),
            Self::Il2Cpp(apis) => il2cpp_create_string(apis, units),
        }
    }
}

static UNITY_RUNTIME: OnceLock<Mutex<Option<UnityRuntime>>> = OnceLock::new();

fn runtime_slot() -> &'static Mutex<Option<UnityRuntime>> {
    UNITY_RUNTIME.get_or_init(|| Mutex::new(None))
}

pub fn set_unity_runtime(runtime: UnityRuntime) {
    *runtime_slot()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(runtime);
}

fn with_unity_runtime<T>(f: impl FnOnce(&UnityRuntime) -> Option<T>) -> Option<T> {
    let runtime = *runtime_slot()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    runtime.as_ref().and_then(f)
}

pub fn clear_unity_runtime() {
    *runtime_slot()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

#[cfg(test)]
pub(crate) fn clear_unity_runtime_for_test() {
    clear_unity_runtime();
}

pub unsafe fn common_solve_mono_string_with_runtime(
    ptr: usize,
    ptr_width: usize,
) -> Option<Vec<u16>> {
    let units = match with_unity_runtime(|rt| rt.get_string(ptr)) {
        Some(units) => units,
        None => unsafe { parse_mono_string(ptr as *const u8, ptr_width) }?,
    };
    if units.len() > TEXT_BUFFER_SIZE {
        return None;
    }
    Some(units)
}

fn fallback_create_mono_string(units: &[u16], origin: Option<usize>) -> usize {
    let ptr_width = std::mem::size_of::<usize>();
    let object_header_len = ptr_width * 2;
    let header_len = object_header_len + std::mem::size_of::<i32>();
    let mut buffer = match origin.and_then(|addr| crate::engine::safe_read::bytes(addr, header_len))
    {
        Some(header) if header.len() == header_len => header,
        _ => vec![0u8; header_len],
    };

    let len = i32::try_from(units.len()).unwrap_or(i32::MAX);
    buffer[object_header_len..header_len].copy_from_slice(&len.to_le_bytes());

    buffer.reserve_exact(units.len() * 2 + 2);
    for unit in units {
        buffer.extend_from_slice(&unit.to_le_bytes());
    }
    buffer.extend_from_slice(&0u16.to_le_bytes());

    let leaked: &'static mut [u8] = Box::leak(buffer.into_boxed_slice());
    leaked.as_ptr() as usize
}

pub fn create_string_csharp(units: &[u16], origin: Option<usize>) -> Option<usize> {
    if let Some(ptr) = with_unity_runtime(|rt| rt.create_string(units)) {
        return Some(ptr);
    }
    Some(fallback_create_mono_string(units, origin))
}

#[cfg(test)]
#[path = "../../tests/unit/engine/unity_runtime.rs"]
mod tests;
