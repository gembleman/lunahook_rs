use super::*;
use std::ffi::{CStr, c_char, c_void};
use std::sync::Mutex;

#[cfg(target_arch = "x86_64")]
use crate::engine::config::{EmbedOp, ExtractionSource, StackSlot, X64StackSlot};

static GLOBALS_LOCK: Mutex<()> = Mutex::new(());

fn addr(f: *const ()) -> usize {
    f as usize
}

mod fake_mono {
    use super::*;

    pub const ASSEMBLY_OTHER: usize = 0x1100;
    pub const ASSEMBLY_TARGET: usize = 0x1200;
    pub const IMAGE_OTHER: usize = 0x2100;
    pub const IMAGE_TARGET: usize = 0x2200;
    pub const KLASS: usize = 0x3200;
    pub const METHOD: usize = 0x4000;
    pub const COMPILED: usize = 0x5000;
    pub const DOMAIN: usize = 0x6000;
    pub const THREAD: usize = 0x6001;
    pub const SENTINEL_STRING: usize = 0x7000;

    pub static DLL_OTHER: &[u8] = b"Other\0";
    pub static DLL_TARGET: &[u8] = b"Assembly-CSharp\0";

    pub static STRING_UNITS: [u16; 3] = [b'a' as u16, b'b' as u16, b'c' as u16];

    pub extern "C" fn root_domain() -> usize {
        DOMAIN
    }
    pub extern "C" fn thread_attach(_domain: usize) -> usize {
        THREAD
    }
    pub extern "C" fn thread_detach(_thread: usize) {}

    pub extern "C" fn assembly_foreach(
        callback: extern "C" fn(usize, *mut c_void),
        user_data: *mut c_void,
    ) {
        callback(ASSEMBLY_OTHER, user_data);
        callback(ASSEMBLY_TARGET, user_data);
    }
    pub extern "C" fn assembly_get_image(assembly: usize) -> usize {
        match assembly {
            ASSEMBLY_OTHER => IMAGE_OTHER,
            ASSEMBLY_TARGET => IMAGE_TARGET,
            _ => 0,
        }
    }
    pub extern "C" fn class_from_name(
        image: usize,
        _namespace: *const c_char,
        _class: *const c_char,
    ) -> usize {
        if image == IMAGE_TARGET { KLASS } else { 0 }
    }
    pub extern "C" fn class_from_name_none(
        _image: usize,
        _namespace: *const c_char,
        _class: *const c_char,
    ) -> usize {
        0
    }
    pub extern "C" fn image_get_name(image: usize) -> *const u8 {
        match image {
            IMAGE_OTHER => DLL_OTHER.as_ptr(),
            IMAGE_TARGET => DLL_TARGET.as_ptr(),
            _ => std::ptr::null(),
        }
    }
    pub extern "C" fn class_get_method_from_name(
        klass: usize,
        _name: *const c_char,
        _argc: i32,
    ) -> usize {
        if klass == KLASS { METHOD } else { 0 }
    }
    pub extern "C" fn compile_method(method: usize) -> usize {
        if method == METHOD { COMPILED } else { 0 }
    }

    pub extern "C" fn domain_get() -> usize {
        DOMAIN
    }
    pub extern "C" fn string_new_utf16(_domain: usize, _text: *const u16, _len: i32) -> usize {
        SENTINEL_STRING
    }
    pub extern "C" fn string_chars(_ptr: usize) -> *const u16 {
        STRING_UNITS.as_ptr()
    }
    pub extern "C" fn string_length(_ptr: usize) -> i32 {
        STRING_UNITS.len() as i32
    }
    pub extern "C" fn string_chars_null(_ptr: usize) -> *const u16 {
        std::ptr::null()
    }
    pub extern "C" fn string_length_zero(_ptr: usize) -> i32 {
        0
    }
    pub extern "C" fn string_length_over_limit(_ptr: usize) -> i32 {
        i32::try_from(crate::protocol::TEXT_BUFFER_SIZE + 1).expect("작은 상수")
    }

    pub fn base_apis() -> super::MonoRuntimeApis {
        super::MonoRuntimeApis {
            mono_get_root_domain: Some(addr(root_domain as *const ())),
            mono_thread_attach: Some(addr(thread_attach as *const ())),
            mono_thread_detach: Some(addr(thread_detach as *const ())),
            mono_assembly_foreach: Some(addr(assembly_foreach as *const ())),
            mono_assembly_get_image: Some(addr(assembly_get_image as *const ())),
            mono_class_from_name: Some(addr(class_from_name as *const ())),
            mono_image_get_name: Some(addr(image_get_name as *const ())),
            mono_class_get_method_from_name: Some(addr(class_get_method_from_name as *const ())),
            mono_compile_method: Some(addr(compile_method as *const ())),
            mono_domain_get: Some(addr(domain_get as *const ())),
            mono_string_new_utf16: Some(addr(string_new_utf16 as *const ())),
            mono_string_chars: Some(addr(string_chars as *const ())),
            mono_string_length: Some(addr(string_length as *const ())),
        }
    }

    pub fn apis_no_match() -> super::MonoRuntimeApis {
        super::MonoRuntimeApis {
            mono_class_from_name: Some(addr(class_from_name_none as *const ())),
            ..base_apis()
        }
    }
}

#[test]
fn mono_get_method_pointer_strict_succeeds_on_exact_dll_match() {
    let apis = fake_mono::base_apis();
    let ptr = mono_get_method_pointer(&apis, "Assembly-CSharp", "NS", "Class", "Method", 1, true);
    assert_eq!(ptr, Some(fake_mono::COMPILED));
}

#[test]
fn mono_get_method_pointer_strict_fails_on_dll_mismatch() {
    let apis = fake_mono::base_apis();
    let ptr = mono_get_method_pointer(&apis, "NoSuchDll", "NS", "Class", "Method", 1, true);
    assert_eq!(ptr, None);
}

#[test]
fn mono_get_method_pointer_non_strict_returns_the_only_candidate_on_dll_mismatch() {
    let apis = fake_mono::base_apis();
    let ptr = mono_get_method_pointer(&apis, "NoSuchDll", "NS", "Class", "Method", 1, false);
    assert_eq!(ptr, Some(fake_mono::COMPILED));
}

#[test]
fn mono_get_method_pointer_dead_fallback_always_fails_like_the_original() {
    let apis = fake_mono::apis_no_match();
    let ptr = mono_get_method_pointer(&apis, "Assembly-CSharp", "NS", "Class", "Method", 1, false);
    assert_eq!(ptr, None);
}

#[test]
fn mono_get_string_reads_chars_and_length_via_api() {
    let apis = fake_mono::base_apis();
    let units = mono_get_string(&apis, 0x1234);
    assert_eq!(units, Some(fake_mono::STRING_UNITS.to_vec()));
}

#[test]
fn mono_get_string_rejects_null_ptr_null_chars_or_zero_length() {
    let apis = fake_mono::base_apis();
    assert_eq!(mono_get_string(&apis, 0), None);

    let null_chars = MonoRuntimeApis {
        mono_string_chars: Some(addr(fake_mono::string_chars_null as *const ())),
        ..fake_mono::base_apis()
    };
    assert_eq!(mono_get_string(&null_chars, 0x1234), None);

    let zero_length = MonoRuntimeApis {
        mono_string_length: Some(addr(fake_mono::string_length_zero as *const ())),
        ..fake_mono::base_apis()
    };
    assert_eq!(mono_get_string(&zero_length, 0x1234), None);
}

#[test]
fn mono_get_string_rejects_length_over_text_buffer_size() {
    let apis = MonoRuntimeApis {
        mono_string_length: Some(addr(fake_mono::string_length_over_limit as *const ())),
        ..fake_mono::base_apis()
    };
    assert_eq!(mono_get_string(&apis, 0x1234), None);
}

#[test]
fn mono_create_string_requires_a_domain() {
    let apis = MonoRuntimeApis {
        mono_domain_get: None,
        ..fake_mono::base_apis()
    };
    assert_eq!(mono_create_string(&apis, &[1, 2, 3]), None);
}

#[test]
fn mono_create_string_succeeds_via_new_utf16() {
    let apis = fake_mono::base_apis();
    let ptr = mono_create_string(&apis, &[1, 2, 3]);
    assert_eq!(ptr, Some(fake_mono::SENTINEL_STRING));
}

mod fake_il2cpp_primary {
    use super::*;

    pub const DOMAIN: usize = 0xd200;
    pub const THREAD: usize = 0xd201;
    pub const ASSEMBLY: usize = 0xa200;
    pub const IMAGE: usize = 0xb200;
    pub const KLASS: usize = 0xc200;
    pub static METHOD_POINTER_VALUE: usize = 0x9999_0001;

    pub extern "C" fn domain_get() -> usize {
        DOMAIN
    }
    pub extern "C" fn thread_attach(_domain: usize) -> usize {
        THREAD
    }
    pub extern "C" fn thread_detach(_thread: usize) {}

    pub extern "C" fn domain_assembly_open(_domain: usize, name: *const c_char) -> usize {
        let name = unsafe { CStr::from_ptr(name) }.to_string_lossy();
        if name == "Assembly-CSharp" {
            ASSEMBLY
        } else {
            0
        }
    }
    pub extern "C" fn assembly_get_image(assembly: usize) -> usize {
        if assembly == ASSEMBLY { IMAGE } else { 0 }
    }
    pub extern "C" fn class_from_name(
        image: usize,
        _namespace: *const c_char,
        _class: *const c_char,
    ) -> usize {
        if image == IMAGE { KLASS } else { 0 }
    }
    pub extern "C" fn domain_get_assemblies(_domain: usize, count: *mut usize) -> *mut usize {
        static ASSEMBLIES: [usize; 1] = [ASSEMBLY];
        unsafe { *count = 1 };
        ASSEMBLIES.as_ptr() as *mut usize
    }
    pub extern "C" fn class_get_method_from_name(
        klass: usize,
        _name: *const c_char,
        _argc: i32,
    ) -> usize {
        if klass == KLASS {
            &raw const METHOD_POINTER_VALUE as usize
        } else {
            0
        }
    }

    pub fn apis() -> super::Il2CppRuntimeApis {
        super::Il2CppRuntimeApis {
            il2cpp_domain_get: Some(addr(domain_get as *const ())),
            il2cpp_thread_attach: Some(addr(thread_attach as *const ())),
            il2cpp_thread_detach: Some(addr(thread_detach as *const ())),
            il2cpp_domain_assembly_open: Some(addr(domain_assembly_open as *const ())),
            il2cpp_assembly_get_image: Some(addr(assembly_get_image as *const ())),
            il2cpp_class_from_name: Some(addr(class_from_name as *const ())),
            il2cpp_domain_get_assemblies: Some(addr(domain_get_assemblies as *const ())),
            il2cpp_class_get_method_from_name: Some(addr(class_get_method_from_name as *const ())),
            ..Default::default()
        }
    }
}

#[test]
fn il2cpp_get_method_pointer_strict_succeeds_via_named_assembly() {
    let apis = fake_il2cpp_primary::apis();
    let ptr = il2cpp_get_method_pointer(&apis, "Assembly-CSharp", "NS", "Class", "Method", 0, true);
    assert_eq!(ptr, Some(fake_il2cpp_primary::METHOD_POINTER_VALUE));
}

#[test]
fn il2cpp_get_method_pointer_strict_fails_on_name_mismatch() {
    let apis = fake_il2cpp_primary::apis();
    let ptr = il2cpp_get_method_pointer(&apis, "Wrong", "NS", "Class", "Method", 0, true);
    assert_eq!(ptr, None);
}

#[test]
fn il2cpp_get_method_pointer_non_strict_falls_back_to_assembly_scan() {
    let apis = fake_il2cpp_primary::apis();
    let ptr = il2cpp_get_method_pointer(&apis, "Wrong", "NS", "Class", "Method", 0, false);
    assert_eq!(ptr, Some(fake_il2cpp_primary::METHOD_POINTER_VALUE));
}

mod fake_il2cpp_outer_fallback {
    use super::*;

    pub const DOMAIN: usize = 0xd300;
    pub const THREAD: usize = 0xd301;
    pub const KLASS_WRONG: usize = 0xc301;
    pub const KLASS_RIGHT: usize = 0xc302;
    pub static METHOD_POINTER_VALUE: usize = 0x9999_0002;

    pub static CLASS_NAME_WRONG: &[u8] = b"OtherClass\0";
    pub static CLASS_NAME_RIGHT: &[u8] = b"Class\0";
    pub static NAMESPACE_EMPTY: &[u8] = b"\0";

    pub extern "C" fn domain_get() -> usize {
        DOMAIN
    }
    pub extern "C" fn thread_attach(_domain: usize) -> usize {
        THREAD
    }
    pub extern "C" fn thread_detach(_thread: usize) {}

    pub extern "C" fn domain_assembly_open(_domain: usize, _name: *const c_char) -> usize {
        0
    }
    pub extern "C" fn assembly_get_image(_assembly: usize) -> usize {
        0
    }
    pub extern "C" fn class_from_name(
        _image: usize,
        _namespace: *const c_char,
        _class: *const c_char,
    ) -> usize {
        0
    }
    pub extern "C" fn domain_get_assemblies(_domain: usize, count: *mut usize) -> *mut usize {
        unsafe { *count = 0 };
        std::ptr::null_mut()
    }

    pub extern "C" fn class_for_each(
        callback: extern "C" fn(usize, *mut c_void),
        user_data: *mut c_void,
    ) {
        callback(KLASS_WRONG, user_data);
        callback(KLASS_RIGHT, user_data);
    }
    pub extern "C" fn class_get_name(klass: usize) -> *const u8 {
        if klass == KLASS_RIGHT {
            CLASS_NAME_RIGHT.as_ptr()
        } else {
            CLASS_NAME_WRONG.as_ptr()
        }
    }
    pub extern "C" fn class_get_namespace(_klass: usize) -> *const u8 {
        NAMESPACE_EMPTY.as_ptr()
    }
    pub extern "C" fn class_get_method_from_name(
        klass: usize,
        _name: *const c_char,
        _argc: i32,
    ) -> usize {
        if klass == KLASS_RIGHT {
            &raw const METHOD_POINTER_VALUE as usize
        } else {
            0
        }
    }

    pub fn apis() -> super::Il2CppRuntimeApis {
        super::Il2CppRuntimeApis {
            il2cpp_domain_get: Some(addr(domain_get as *const ())),
            il2cpp_thread_attach: Some(addr(thread_attach as *const ())),
            il2cpp_thread_detach: Some(addr(thread_detach as *const ())),
            il2cpp_domain_assembly_open: Some(addr(domain_assembly_open as *const ())),
            il2cpp_assembly_get_image: Some(addr(assembly_get_image as *const ())),
            il2cpp_class_from_name: Some(addr(class_from_name as *const ())),
            il2cpp_domain_get_assemblies: Some(addr(domain_get_assemblies as *const ())),
            il2cpp_class_for_each: Some(addr(class_for_each as *const ())),
            il2cpp_class_get_name: Some(addr(class_get_name as *const ())),
            il2cpp_class_get_namespace: Some(addr(class_get_namespace as *const ())),
            il2cpp_class_get_method_from_name: Some(addr(class_get_method_from_name as *const ())),
            ..Default::default()
        }
    }
}

#[test]
fn il2cpp_get_method_pointer_outer_name_fallback_succeeds_unlike_mono() {
    let apis = fake_il2cpp_outer_fallback::apis();
    let ptr = il2cpp_get_method_pointer(&apis, "Assembly-CSharp", "", "Class", "Method", 0, false);
    assert_eq!(ptr, Some(fake_il2cpp_outer_fallback::METHOD_POINTER_VALUE));
}

#[test]
fn il2cpp_get_method_pointer_outer_name_fallback_is_skipped_when_strict() {
    let apis = fake_il2cpp_outer_fallback::apis();
    let ptr = il2cpp_get_method_pointer(&apis, "Assembly-CSharp", "", "Class", "Method", 0, true);
    assert_eq!(ptr, None);
}

mod fake_il2cpp_string {
    use super::*;

    pub static UNITS: [u16; 4] = [b'w' as u16, b'x' as u16, b'y' as u16, b'z' as u16];
    pub const SENTINEL_STRING: usize = 0x8000;

    pub extern "C" fn string_chars(_ptr: usize) -> *const u16 {
        UNITS.as_ptr()
    }
    pub extern "C" fn string_length(_ptr: usize) -> i32 {
        UNITS.len() as i32
    }
    pub extern "C" fn string_length_over_limit(_ptr: usize) -> i32 {
        i32::try_from(crate::protocol::TEXT_BUFFER_SIZE + 1).expect("작은 상수")
    }
    pub extern "C" fn string_new_utf16(_text: *const u16, _len: u32) -> usize {
        SENTINEL_STRING
    }

    pub fn apis() -> super::Il2CppRuntimeApis {
        super::Il2CppRuntimeApis {
            il2cpp_string_chars: Some(addr(string_chars as *const ())),
            il2cpp_string_length: Some(addr(string_length as *const ())),
            il2cpp_string_new_utf16: Some(addr(string_new_utf16 as *const ())),
            ..Default::default()
        }
    }
}

#[test]
fn il2cpp_get_string_reads_chars_and_length_via_api() {
    let apis = fake_il2cpp_string::apis();
    assert_eq!(
        il2cpp_get_string(&apis, 0x1),
        Some(fake_il2cpp_string::UNITS.to_vec())
    );
    assert_eq!(il2cpp_get_string(&apis, 0), None);
}

#[test]
fn il2cpp_get_string_rejects_length_over_text_buffer_size() {
    let apis = Il2CppRuntimeApis {
        il2cpp_string_length: Some(addr(
            fake_il2cpp_string::string_length_over_limit as *const (),
        )),
        ..fake_il2cpp_string::apis()
    };
    assert_eq!(il2cpp_get_string(&apis, 0x1), None);
}

#[test]
fn il2cpp_create_string_succeeds_via_new_utf16() {
    let apis = fake_il2cpp_string::apis();
    assert_eq!(
        il2cpp_create_string(&apis, &[1, 2, 3]),
        Some(fake_il2cpp_string::SENTINEL_STRING)
    );
}

#[test]
fn il2cpp_create_string_fails_without_export() {
    let apis = Il2CppRuntimeApis::default();
    assert_eq!(il2cpp_create_string(&apis, &[1, 2, 3]), None);
}

fn mono_string_fixture(units: &[u16]) -> Vec<u8> {
    let ptr_width = std::mem::size_of::<usize>();
    let mut bytes = vec![0u8; ptr_width * 2 + 4];
    let len = u32::try_from(units.len()).expect("fixture length fits");
    bytes[ptr_width * 2..ptr_width * 2 + 4].copy_from_slice(&len.to_le_bytes());
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

#[test]
fn common_solve_uses_parse_mono_string_when_no_runtime_is_installed() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    let units = [b'h' as u16, b'i' as u16];
    let fixture = mono_string_fixture(&units);
    let ptr = fixture.as_ptr() as usize;
    let ptr_width = std::mem::size_of::<usize>();

    let result = unsafe { common_solve_mono_string_with_runtime(ptr, ptr_width) };
    assert_eq!(result, Some(units.to_vec()));

    clear_unity_runtime_for_test();
}

#[test]
fn common_solve_prefers_the_runtime_get_string_over_the_raw_parse() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    let raw_units = [b'r' as u16, b'a' as u16, b'w' as u16];
    let fixture = mono_string_fixture(&raw_units);
    let ptr = fixture.as_ptr() as usize;
    let ptr_width = std::mem::size_of::<usize>();

    set_unity_runtime(UnityRuntime::Mono(fake_mono::base_apis()));
    let result = unsafe { common_solve_mono_string_with_runtime(ptr, ptr_width) };
    assert_eq!(result, Some(fake_mono::STRING_UNITS.to_vec()));

    clear_unity_runtime_for_test();
}

#[test]
fn common_solve_falls_back_to_raw_parse_when_the_runtime_get_string_fails() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    let units = [b'f' as u16, b'b' as u16];
    let fixture = mono_string_fixture(&units);
    let ptr = fixture.as_ptr() as usize;
    let ptr_width = std::mem::size_of::<usize>();

    let failing_runtime = MonoRuntimeApis {
        mono_string_chars: Some(addr(fake_mono::string_chars_null as *const ())),
        ..fake_mono::base_apis()
    };
    set_unity_runtime(UnityRuntime::Mono(failing_runtime));
    let result = unsafe { common_solve_mono_string_with_runtime(ptr, ptr_width) };
    assert_eq!(result, Some(units.to_vec()));

    clear_unity_runtime_for_test();
}

#[test]
fn common_solve_applies_the_text_buffer_bound() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    let oversized: Vec<u16> = vec![b'z' as u16; TEXT_BUFFER_SIZE + 1];
    let fixture = mono_string_fixture(&oversized);
    let ptr = fixture.as_ptr() as usize;
    let ptr_width = std::mem::size_of::<usize>();

    let result = unsafe { common_solve_mono_string_with_runtime(ptr, ptr_width) };
    assert_eq!(result, None);

    clear_unity_runtime_for_test();
}

#[test]
fn create_string_csharp_prefers_the_runtime_create_string() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    set_unity_runtime(UnityRuntime::Mono(fake_mono::base_apis()));
    let units: Vec<u16> = "hi".encode_utf16().collect();
    let ptr = create_string_csharp(&units, None);
    assert_eq!(ptr, Some(fake_mono::SENTINEL_STRING));

    clear_unity_runtime_for_test();
}

#[test]
fn create_string_csharp_fallback_copies_the_header_and_sizes_the_buffer_correctly() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    let ptr_width = std::mem::size_of::<usize>();
    let header_len = ptr_width * 2 + 4;
    let origin_header = vec![0xAAu8; header_len];
    let origin_addr = origin_header.as_ptr() as usize;

    let units: Vec<u16> = "hello world".encode_utf16().collect();
    let ptr = create_string_csharp(&units, Some(origin_addr)).expect("fallback allocates");

    let vtable_bytes = crate::engine::safe_read::bytes(ptr, ptr_width * 2).unwrap();
    assert!(vtable_bytes.iter().all(|&b| b == 0xAA));

    let length_bytes = crate::engine::safe_read::bytes(ptr + ptr_width * 2, 4).unwrap();
    let length = i32::from_le_bytes(length_bytes.try_into().unwrap());
    assert_eq!(length, i32::try_from(units.len()).unwrap());

    let chars_offset = header_len;
    let chars_bytes =
        crate::engine::safe_read::bytes(ptr + chars_offset, units.len() * 2 + 2).unwrap();
    for (i, unit) in units.iter().enumerate() {
        let bytes = [chars_bytes[i * 2], chars_bytes[i * 2 + 1]];
        assert_eq!(u16::from_le_bytes(bytes), *unit);
    }
    assert_eq!(&chars_bytes[units.len() * 2..], &[0, 0]);

    clear_unity_runtime_for_test();
}

#[test]
fn create_string_csharp_fallback_zero_fills_the_header_without_an_origin() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    let ptr_width = std::mem::size_of::<usize>();
    let units: Vec<u16> = "x".encode_utf16().collect();
    let ptr = create_string_csharp(&units, None).expect("fallback allocates");

    let vtable_bytes = crate::engine::safe_read::bytes(ptr, ptr_width * 2).unwrap();
    assert!(vtable_bytes.iter().all(|&b| b == 0));

    clear_unity_runtime_for_test();
}

#[test]
fn mono_runtime_apis_resolve_looks_up_every_export_by_name() {
    let apis = MonoRuntimeApis::resolve(|name| match name {
        "mono_get_root_domain" => Some(0x10),
        "mono_thread_attach" => Some(0x11),
        "mono_thread_detach" => Some(0x12),
        "mono_assembly_foreach" => Some(0x13),
        "mono_assembly_get_image" => Some(0x14),
        "mono_class_from_name" => Some(0x15),
        "mono_image_get_name" => Some(0x16),
        "mono_class_get_method_from_name" => Some(0x17),
        "mono_compile_method" => Some(0x18),
        "mono_domain_get" => Some(0x19),
        "mono_string_new_utf16" => Some(0x1a),
        "mono_string_chars" => Some(0x1b),
        "mono_string_length" => Some(0x1c),
        _ => None,
    });
    assert_eq!(
        apis,
        MonoRuntimeApis {
            mono_get_root_domain: Some(0x10),
            mono_thread_attach: Some(0x11),
            mono_thread_detach: Some(0x12),
            mono_assembly_foreach: Some(0x13),
            mono_assembly_get_image: Some(0x14),
            mono_class_from_name: Some(0x15),
            mono_image_get_name: Some(0x16),
            mono_class_get_method_from_name: Some(0x17),
            mono_compile_method: Some(0x18),
            mono_domain_get: Some(0x19),
            mono_string_new_utf16: Some(0x1a),
            mono_string_chars: Some(0x1b),
            mono_string_length: Some(0x1c),
        }
    );
}

#[test]
fn mono_runtime_apis_resolve_leaves_missing_exports_as_none() {
    let apis = MonoRuntimeApis::resolve(|_name| None);
    assert_eq!(apis, MonoRuntimeApis::default());
}

#[test]
fn il2cpp_runtime_apis_resolve_looks_up_every_export_by_name() {
    let apis = Il2CppRuntimeApis::resolve(|name| match name {
        "il2cpp_domain_get" => Some(0x20),
        "il2cpp_thread_attach" => Some(0x21),
        "il2cpp_thread_detach" => Some(0x22),
        "il2cpp_domain_assembly_open" => Some(0x23),
        "il2cpp_assembly_get_image" => Some(0x24),
        "il2cpp_class_from_name" => Some(0x25),
        "il2cpp_domain_get_assemblies" => Some(0x26),
        "il2cpp_class_for_each" => Some(0x27),
        "il2cpp_image_get_class_count" => Some(0x28),
        "il2cpp_image_get_class" => Some(0x29),
        "il2cpp_class_get_name" => Some(0x2a),
        "il2cpp_class_get_namespace" => Some(0x2b),
        "il2cpp_class_get_method_from_name" => Some(0x2c),
        "il2cpp_string_new_utf16" => Some(0x2d),
        "il2cpp_string_chars" => Some(0x2e),
        "il2cpp_string_length" => Some(0x2f),
        _ => None,
    });
    assert_eq!(
        apis,
        Il2CppRuntimeApis {
            il2cpp_domain_get: Some(0x20),
            il2cpp_thread_attach: Some(0x21),
            il2cpp_thread_detach: Some(0x22),
            il2cpp_domain_assembly_open: Some(0x23),
            il2cpp_assembly_get_image: Some(0x24),
            il2cpp_class_from_name: Some(0x25),
            il2cpp_domain_get_assemblies: Some(0x26),
            il2cpp_class_for_each: Some(0x27),
            il2cpp_image_get_class_count: Some(0x28),
            il2cpp_image_get_class: Some(0x29),
            il2cpp_class_get_name: Some(0x2a),
            il2cpp_class_get_namespace: Some(0x2b),
            il2cpp_class_get_method_from_name: Some(0x2c),
            il2cpp_string_new_utf16: Some(0x2d),
            il2cpp_string_chars: Some(0x2e),
            il2cpp_string_length: Some(0x2f),
        }
    );
}

#[test]
fn il2cpp_runtime_apis_resolve_leaves_missing_exports_as_none() {
    let apis = Il2CppRuntimeApis::resolve(|_name| None);
    assert_eq!(apis, Il2CppRuntimeApis::default());
}

#[test]
fn unity_runtime_dispatches_to_the_mono_implementation() {
    let runtime = UnityRuntime::Mono(fake_mono::base_apis());
    assert_eq!(
        runtime.get_method_pointer("Assembly-CSharp", "NS", "Class", "Method", 1, true),
        Some(fake_mono::COMPILED)
    );
    assert_eq!(
        runtime.get_string(0x1234),
        Some(fake_mono::STRING_UNITS.to_vec())
    );
    assert_eq!(
        runtime.create_string(&[1, 2, 3]),
        Some(fake_mono::SENTINEL_STRING)
    );
}

#[cfg(target_arch = "x86_64")]
struct NullReader;

#[cfg(target_arch = "x86_64")]
impl crate::engine::pipeline::MemoryReader for NullReader {
    fn read(&self, _addr: usize, _len: usize) -> Option<Vec<u8>> {
        None
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn extract_reads_a_csharp_string_argument_from_a_register_source() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    let config = crate::engine::config::HookConfig::csharp_hook(
        crate::engine::Architecture::X64,
        &crate::engine::mono::COMMON_HOOK_INFO[0],
    );
    assert!(
        config
            .hook_type
            .contains(crate::params::HookType::CSHARP_STRING)
    );
    let param = config.hook_param(0x1000).unwrap();

    let units = [b'h' as u16, b'i' as u16];
    let fixture = mono_string_fixture(&units);

    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    context.rcx = fixture.as_ptr() as usize;

    let reader = NullReader;
    let output = crate::engine::pipeline::extract(&config, &param, &context, &reader)
        .expect("CSHARP_STRING path should extract via the fallback mono string parser");
    let expected: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    assert_eq!(output.bytes, expected);

    clear_unity_runtime_for_test();
}

#[test]
#[cfg(target_arch = "x86_64")]
fn mono_csharp_embed_callback_rewrites_a_register_argument() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    let config = crate::engine::config::HookConfig::csharp_hook(
        crate::engine::Architecture::X64,
        &crate::engine::mono::COMMON_HOOK_INFO[0],
    );
    assert_eq!(
        config.extraction.source,
        ExtractionSource::Register(crate::engine::config::Register::Rcx)
    );

    let origin_units = [b'o' as u16, b'l' as u16, b'd' as u16];
    let origin_fixture = mono_string_fixture(&origin_units);

    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    context.rcx = origin_fixture.as_ptr() as usize;

    let translated: Vec<u8> = "translated"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();

    let result = crate::engine::mono::mono_csharp_embed_callback(&config, &context, &translated)
        .expect("register embed should succeed via the fallback string builder");
    assert_eq!(result.ops.len(), 1);
    let EmbedOp::RegisterValue { register, value } = &result.ops[0] else {
        panic!("expected RegisterValue op, got {:?}", result.ops[0]);
    };
    assert_eq!(*register, crate::engine::config::Register::Rcx);

    let units = unsafe { crate::engine::mono::parse_mono_string(*value as *const u8, 8) }
        .expect("new pointer parses as a mono string");
    let expected: Vec<u16> = "translated".encode_utf16().collect();
    assert_eq!(units, expected);

    clear_unity_runtime_for_test();
}

#[test]
#[cfg(target_arch = "x86_64")]
fn mono_csharp_embed_callback_rewrites_a_stack_argument() {
    let _guard = GLOBALS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_unity_runtime_for_test();

    let mut config = crate::engine::config::HookConfig::csharp_hook(
        crate::engine::Architecture::X64,
        &crate::engine::mono::COMMON_HOOK_INFO[0],
    );
    config.extraction.source = ExtractionSource::Stack(StackSlot::X64(X64StackSlot(5)));

    let origin_units = [b'o' as u16, b'l' as u16, b'd' as u16];
    let origin_fixture = mono_string_fixture(&origin_units);

    let mut stack = vec![0usize; 8];
    stack[5] = origin_fixture.as_ptr() as usize;

    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();

    let translated: Vec<u8> = "translated"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();

    let result = crate::engine::mono::mono_csharp_embed_callback(&config, &context, &translated)
        .expect("stack embed should succeed via the fallback string builder");
    assert_eq!(result.ops.len(), 1);
    let EmbedOp::InPlace { address, bytes } = &result.ops[0] else {
        panic!("expected InPlace op, got {:?}", result.ops[0]);
    };
    assert_eq!(*address, context.stack_slot_address(5).unwrap());

    let mut ptr_bytes = [0u8; 8];
    ptr_bytes.copy_from_slice(bytes);
    let ptr = usize::from_ne_bytes(ptr_bytes);
    let units = unsafe { crate::engine::mono::parse_mono_string(ptr as *const u8, 8) }
        .expect("new pointer parses as a mono string");
    let expected: Vec<u16> = "translated".encode_utf16().collect();
    assert_eq!(units, expected);

    clear_unity_runtime_for_test();
}

#[test]
fn unity_runtime_dispatches_to_the_il2cpp_implementation() {
    let runtime = UnityRuntime::Il2Cpp(fake_il2cpp_primary::apis());
    assert_eq!(
        runtime.get_method_pointer("Assembly-CSharp", "NS", "Class", "Method", 0, true),
        Some(fake_il2cpp_primary::METHOD_POINTER_VALUE)
    );

    let string_runtime = UnityRuntime::Il2Cpp(fake_il2cpp_string::apis());
    assert_eq!(
        string_runtime.get_string(0x1),
        Some(fake_il2cpp_string::UNITS.to_vec())
    );
    assert_eq!(
        string_runtime.create_string(&[1, 2, 3]),
        Some(fake_il2cpp_string::SENTINEL_STRING)
    );
}
