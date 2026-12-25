use super::*;
use crate::engine::ExportEvidence;

fn mono_string_fixture(ptr_width: usize, units: &[u16]) -> Vec<u8> {
    let mut bytes = vec![0u8; ptr_width * 2 + 4];
    for w in 0..ptr_width {
        bytes[w] = 0x80;
        bytes[ptr_width + w] = 0x40;
    }
    let len = u32::try_from(units.len()).expect("fixture length fits");
    bytes[ptr_width * 2..ptr_width * 2 + 4].copy_from_slice(&len.to_le_bytes());
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

#[test]
fn parse_mono_string_reads_length_and_chars_at_raw_offset() {
    let fixture = mono_string_fixture(8, &[b'a' as u16, b'b' as u16, b'c' as u16]);
    let units = unsafe { parse_mono_string(fixture.as_ptr(), 8) }.expect("x64 fixture parses");
    assert_eq!(units, vec![97, 98, 99]);

    let fixture = mono_string_fixture(4, &[0x3042, 0x3044]);
    let units = unsafe { parse_mono_string(fixture.as_ptr(), 4) }.expect("x86 fixture parses");
    assert_eq!(units, vec![0x3042, 0x3044]);
}

#[test]
fn parse_mono_string_rejects_null_empty_embedded_nul_and_unterminated() {
    assert!(unsafe { parse_mono_string(std::ptr::null(), 8) }.is_none());

    let empty = mono_string_fixture(8, &[]);

    assert!(unsafe { parse_mono_string(empty.as_ptr(), 8) }.is_none());

    let embedded = mono_string_fixture(8, &[b'a' as u16, 0, b'b' as u16]);
    assert!(unsafe { parse_mono_string(embedded.as_ptr(), 8) }.is_none());

    let mut unterminated = mono_string_fixture(8, &[b'x' as u16, b'y' as u16]);
    unterminated.truncate(20 + 4);
    unterminated[16..20].copy_from_slice(&1u32.to_le_bytes());
    assert!(unsafe { parse_mono_string(unterminated.as_ptr(), 8) }.is_none());
}

#[test]
fn common_solve_mono_string_applies_the_buffer_bound() {
    let small = mono_string_fixture(8, &[b'x' as u16; 4]);
    let units = unsafe { common_solve_mono_string(small.as_ptr() as usize, 8) };
    assert_eq!(units, Some(vec![b'x' as u16; 4]));
}

#[test]
fn config_for_special_entries_uses_text_fun_and_zero_offset() {
    let func = &MONO_FUNCTIONS_X64[0];
    let config = HookConfig::mono_string_api(Architecture::X64, func);
    assert_eq!(config.name, "mono_string_to_utf8");
    assert_eq!(
        config.hook_type,
        HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::NO_CONTEXT
    );
    assert_eq!(config.extraction.source.hook_offset(), Some(0));
    assert!(config.text_fun.is_some());
    assert!(config.filter.is_some());
    assert_eq!(config.extraction.encoding, SourceEncoding::Utf16);
}

#[test]
fn config_for_plain_entries_uses_the_stack_slot() {
    let func = &MONO_FUNCTIONS_X86[9];
    let x86 = HookConfig::mono_string_api(Architecture::X86, func);
    assert_eq!(
        x86.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
    assert_eq!(x86.extraction.source.hook_offset(), Some(4));
    assert!(x86.text_fun.is_none());
    assert_eq!(x86.hook_type, HookType::USING_STRING | HookType::CODEC_UTF8);
    assert_eq!(x86.extraction.encoding, SourceEncoding::Utf8);

    let x64 = HookConfig::mono_string_api(Architecture::X64, func);
    assert_eq!(
        x64.extraction.source,
        ExtractionSource::Stack(StackSlot::X64(X64StackSlot(1)))
    );
    assert_eq!(x64.extraction.source.hook_offset(), Some(8));
}

#[test]
fn discover_materializes_every_present_export_per_arch() {
    let adapter = MonoDllHookAdapter;
    let input = ExportEvidence::new(
        Architecture::X86,
        [
            ExportSymbol::new("mono-2.0-bdwgc.dll", "mono_string_to_utf8", 0x1000),
            ExportSymbol::new("mono-2.0-bdwgc.dll", "mono_string_new", 0x2000),
            ExportSymbol::new("mono-2.0-bdwgc.dll", "mono_string_chars", 0x3000),
            ExportSymbol::new(
                "mono-2.0-bdwgc.dll",
                "mono_register_bundled_assemblies",
                0x4000,
            ),
        ],
    );
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 3);
    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert_eq!(
        names,
        vec![
            "mono_string_to_utf8",
            "mono_string_chars",
            "mono_string_new"
        ]
    );
    assert!(
        candidates
            .iter()
            .all(|c| c.config.architecture == Architecture::X86)
    );
    let addresses: Vec<usize> = candidates.iter().map(|c| c.address).collect();
    assert_eq!(addresses, vec![0x1000, 0x3000, 0x2000]);
}

#[test]
fn discover_is_dual_architecture() {
    let adapter = MonoDllHookAdapter;
    let x64 = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("mono.dll", "mono_string_to_utf8", 0x1000),
            ExportSymbol::new("mono.dll", "mono_string_to_utf16", 0x2000),
        ],
    );
    let candidates = adapter.discover(&x64).candidates().to_vec();
    assert_eq!(candidates.len(), 2);
    assert!(
        candidates
            .iter()
            .all(|c| c.config.architecture == Architecture::X64)
    );

    let with_extra = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new("mono.dll", "mono_string_new", 0x3000)],
    );
    assert_eq!(adapter.discover(&with_extra), DiscoveryResult::NoMatch);
}

#[test]
fn discover_is_no_match_without_mono_exports() {
    let adapter = MonoDllHookAdapter;
    let input = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "GameAssembly.dll",
            "il2cpp_string_new",
            0x1000,
        )],
    );
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}

fn w(text: &str) -> Vec<u16> {
    text.chars().map(|c| c as u16).collect()
}

#[test]
#[allow(unpredictable_function_pointer_comparisons)]
fn csharp_hook_builds_config_per_row_class() {
    let plain = HookConfig::csharp_hook(Architecture::X64, &COMMON_HOOK_INFO[0]);
    assert_eq!(plain.name, "mono_csharp");
    assert_eq!(
        plain.hook_type,
        HookType::USING_STRING
            | HookType::CODEC_UTF16
            | HookType::FULL_STRING
            | HookType::CSHARP_STRING
    );
    assert_eq!(
        plain.extraction.source.hook_offset(),
        Some(Register::Rcx.reg_offset())
    );
    assert!(plain.text_fun.is_none());
    assert!(plain.filter.is_none());

    let tmp = HookConfig::csharp_hook(Architecture::X86, &COMMON_HOOK_INFO[6]);
    assert_eq!(tmp.architecture, Architecture::X86);
    assert!(tmp.hook_type.contains(HookType::EMBED_ABLE));
    assert!(tmp.hook_type.contains(HookType::CSHARP_STRING));
    assert_eq!(
        tmp.filter,
        Some(tmp_csharp_filter as crate::params::FilterFun)
    );
    assert!(tmp.text_fun.is_none());

    let splice = HookConfig::csharp_hook(Architecture::X64, &COMMON_HOOK_INFO[3]);
    assert!(splice.text_fun.is_some());
    assert!(!splice.hook_type.contains(HookType::CSHARP_STRING));

    let ch = HookConfig::csharp_hook(Architecture::X64, &EXTRA_HOOK_INFO[2]);
    assert_eq!(ch.hook_type, HookType::USING_CHAR | HookType::CODEC_UTF16);
    assert_eq!(
        ch.extraction.source.hook_offset(),
        Some(Register::Rdx.reg_offset())
    );
    assert!(!ch.hook_type.contains(HookType::EMBED_ABLE));
}

#[test]
fn csharp_hook_param_carries_the_wire_offset_and_name() {
    let config = HookConfig::csharp_hook(Architecture::X64, &COMMON_HOOK_INFO[0]);
    let param = config.hook_param(0x1000).unwrap();
    assert_eq!(param.offset, Register::Rcx.reg_offset());
    assert_eq!(&param.name[..12], b"mono_csharp\0");
}

#[test]
fn csharp_arg_source_maps_x64_registers_and_x86_stack_slots() {
    assert_eq!(
        HookConfig::csharp_arg_source(Architecture::X64, 1),
        ExtractionSource::Register(Register::Rcx)
    );
    assert_eq!(
        HookConfig::csharp_arg_source(Architecture::X64, 2),
        ExtractionSource::Register(Register::Rdx)
    );
    assert_eq!(
        HookConfig::csharp_arg_source(Architecture::X64, 3),
        ExtractionSource::Register(Register::R8)
    );
    assert_eq!(
        HookConfig::csharp_arg_source(Architecture::X64, 4),
        ExtractionSource::Register(Register::R9)
    );
    assert_eq!(
        HookConfig::csharp_arg_source(Architecture::X64, 5),
        ExtractionSource::Stack(StackSlot::X64(X64StackSlot(5)))
    );

    assert_eq!(
        HookConfig::csharp_arg_source(Architecture::X86, 1),
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
    assert_eq!(
        HookConfig::csharp_arg_source(Architecture::X86, 5),
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5)))
    );
}

#[test]
fn csharp_hooks_enumerates_common_and_arch_filtered_extra() {
    assert_eq!(csharp_hooks(Architecture::X64).count(), 15 + 5);
    assert_eq!(csharp_hooks(Architecture::X86).count(), 15 + 3);
    let names: Vec<String> = csharp_hooks(Architecture::X64)
        .map(FunctionInfo::info)
        .collect();
    assert_eq!(names[0], "mscorlib:System:String:ToCharArray:0");
    assert_eq!(names[14], "UGUI::UILabel:set_text:1");
    assert!(
        names
            .iter()
            .any(|n| n.ends_with("RevealableText:SetTextValue:1"))
    );
    assert!(!csharp_hooks(Architecture::X86).any(|i| i.x64_only));
}

#[test]
fn csharp_hook_groups_splits_common_and_extra_by_strict() {
    let groups_x64 = csharp_hook_groups(Architecture::X64);
    assert!(!groups_x64[0].strict);
    assert!(groups_x64[1].strict);

    assert_eq!(groups_x64[0].hooks.len(), 15);
    let common_names: Vec<String> = groups_x64[0].hooks.iter().map(|h| h.info()).collect();
    assert_eq!(common_names[0], "mscorlib:System:String:ToCharArray:0");
    assert_eq!(common_names[14], "UGUI::UILabel:set_text:1");

    assert_eq!(groups_x64[1].hooks.len(), 5);

    let groups_x86 = csharp_hook_groups(Architecture::X86);
    assert_eq!(groups_x86[1].hooks.len(), 3);
    assert!(!groups_x86[1].hooks.iter().any(|h| h.x64_only));

    assert!(EXTRA_HOOK_INFO[0].embed);
    assert!(EXTRA_HOOK_INFO[1].embed);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn substring_text_fun_splices_a_middle_span() {
    let fixture = mono_string_fixture(8, &[b'a' as u16, b'b' as u16, b'c' as u16, b'd' as u16]);
    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    context.rcx = fixture.as_ptr() as usize;
    context.rdx = 1;
    context.r8 = 2;
    let mut buffer = FilterBuffer::new();
    csharp_substring_text_fun(&context, &HookParam::new(0), &mut buffer, &mut None);
    assert_eq!(buffer.as_utf16(), vec![b'b' as u16, b'c' as u16]);

    context.rdx = 0;
    context.r8 = 3;
    let mut buffer = FilterBuffer::new();
    csharp_substring_text_fun(&context, &HookParam::new(0), &mut buffer, &mut None);
    assert_eq!(
        buffer.as_utf16(),
        vec![b'a' as u16, b'b' as u16, b'c' as u16]
    );
}

#[test]
#[cfg(target_arch = "x86_64")]
fn substring_text_fun_rejects_bad_spans() {
    let fixture = mono_string_fixture(8, &[b'a' as u16, b'b' as u16, b'c' as u16, b'd' as u16]);
    let embedded = mono_string_fixture(8, &[b'a' as u16, 0, b'c' as u16]);
    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    let check = |context: &crate::context::X64HookContext, label: &str| {
        let mut buffer = FilterBuffer::new();
        csharp_substring_text_fun(context, &HookParam::new(0), &mut buffer, &mut None);
        assert!(buffer.is_empty(), "{label} should leave the buffer empty");
    };

    check(&context, "null string");

    context.rcx = fixture.as_ptr() as usize;
    context.rdx = 5;
    context.r8 = 1;
    check(&context, "start beyond object length");

    context.rdx = 2;
    context.r8 = 3;
    check(&context, "length beyond remaining");

    context.rcx = embedded.as_ptr() as usize;
    context.rdx = 0;
    context.r8 = 2;
    check(&context, "embedded NUL");
}

#[test]
fn tmp_csharp_filter_strips_tmp_inline_tags() {
    let mut buffer = FilterBuffer::from_utf16(&w("a<line-height=12>日中<sprite anim=x>b"));
    tmp_csharp_filter(&mut buffer, &HookParam::new(0));
    assert_eq!(buffer.as_utf16(), w("a日中b"));

    let mut buffer = FilterBuffer::from_utf16(&w("a<noparse>日中</noparse>b"));
    tmp_csharp_filter(&mut buffer, &HookParam::new(0));
    assert_eq!(buffer.as_utf16(), w("a日中b"));
}

#[test]
fn naninovel_filter_removes_br_and_unwraps_ruby() {
    let mut buffer = FilterBuffer::from_utf16(&w("a<br>中<ruby x>注</ruby>b"));
    naninovel_revealable_text_filter(&mut buffer, &HookParam::new(0));
    assert_eq!(buffer.as_utf16(), w("a中注b"));

    let mut buffer = FilterBuffer::from_utf16(&w("x<ruby a>b"));
    naninovel_revealable_text_filter(&mut buffer, &HookParam::new(0));
    assert_eq!(buffer.as_utf16(), w("x<ruby a>b"));

    let mut buffer = FilterBuffer::from_utf16(&w("x<ruby>中注</i>尾"));
    naninovel_revealable_text_filter(&mut buffer, &HookParam::new(0));
    assert_eq!(buffer.as_utf16(), w("x<ruby>中注</i>尾"));

    let mut buffer = FilterBuffer::from_utf16(&w("<ruby>一</ruby>・<ruby>二</ruby>"));
    naninovel_revealable_text_filter(&mut buffer, &HookParam::new(0));
    assert_eq!(buffer.as_utf16(), w("一・二"));
}

mod fake_mono {
    use super::*;

    pub const DOMAIN: usize = 0xd000;
    pub const THREAD: usize = 0xd001;
    pub const ASSEMBLY: usize = 0xa000;
    pub const IMAGE: usize = 0xb000;
    pub const TABLE: usize = 0xc000;
    pub const KLASS: usize = 0xe000;
    pub const METHOD: usize = 0xf000;
    pub const SIG: usize = 0xf001;
    pub const TYPE: usize = 0xf002;
    pub const COMPILED: usize = 0x77000;

    pub static IMAGE_NAME: &[u8] = b"Assembly-CSharp\0";
    pub static NAMESPACE: &[u8] = b"Assets.Scripts\0";
    pub static CLASS_NAME: &[u8] = b"Foo\0";
    pub static FULL_NAME: &[u8] = b"asm:ns:Foo:Bar (System.String)\0";
    pub static STRING_TYPE: &[u8] = b"System.String\0";

    pub extern "C" fn root_domain() -> usize {
        DOMAIN
    }
    pub extern "C" fn thread_attach(_domain: usize) -> usize {
        THREAD
    }
    pub extern "C" fn thread_detach(_thread: usize) {}
    pub extern "C" fn assembly_foreach(
        callback: extern "C" fn(usize, *mut std::ffi::c_void),
        user_data: *mut std::ffi::c_void,
    ) {
        callback(ASSEMBLY, user_data);
    }
    pub extern "C" fn assembly_get_image(_assembly: usize) -> usize {
        IMAGE
    }
    pub extern "C" fn image_get_table_info(_image: usize, _table: i32) -> usize {
        TABLE
    }
    pub extern "C" fn table_info_get_rows(_table: usize) -> i32 {
        1
    }
    pub extern "C" fn class_get(_image: usize, _token: u32) -> usize {
        KLASS
    }
    pub extern "C" fn class_get_image(_klass: usize) -> usize {
        IMAGE
    }
    pub extern "C" fn image_get_name(_image: usize) -> *const u8 {
        IMAGE_NAME.as_ptr()
    }
    pub extern "C" fn class_get_namespace(_klass: usize) -> *const u8 {
        NAMESPACE.as_ptr()
    }
    pub extern "C" fn class_get_name(_klass: usize) -> *const u8 {
        CLASS_NAME.as_ptr()
    }
    pub extern "C" fn class_get_methods(_klass: usize, iter: *mut *mut std::ffi::c_void) -> usize {
        let state = iter as *mut i32;
        if unsafe { *state } == 0 {
            unsafe { *state = 1 };
            METHOD
        } else {
            0
        }
    }
    pub extern "C" fn method_full_name(_method: usize, _with_sig: i32) -> *const u8 {
        FULL_NAME.as_ptr()
    }
    pub extern "C" fn method_signature(_method: usize) -> usize {
        SIG
    }
    pub extern "C" fn signature_get_param_count(_sig: usize) -> u32 {
        1
    }
    pub extern "C" fn signature_get_params(_sig: usize, iter: *mut *mut std::ffi::c_void) -> usize {
        let state = iter as *mut i32;
        if unsafe { *state } == 0 {
            unsafe { *state = 1 };
            TYPE
        } else {
            0
        }
    }
    pub extern "C" fn type_get_name(_ty: usize) -> *const u8 {
        STRING_TYPE.as_ptr()
    }
    pub extern "C" fn compile_method(_method: usize) -> usize {
        COMPILED
    }

    pub fn full_apis() -> MonoLoopApis {
        MonoLoopApis {
            mono_get_root_domain: Some(root_domain as *const () as usize),
            mono_thread_attach: Some(thread_attach as *const () as usize),
            mono_thread_detach: Some(thread_detach as *const () as usize),
            mono_assembly_foreach: Some(assembly_foreach as *const () as usize),
            mono_assembly_get_image: Some(assembly_get_image as *const () as usize),
            mono_image_get_table_info: Some(image_get_table_info as *const () as usize),
            mono_table_info_get_rows: Some(table_info_get_rows as *const () as usize),
            mono_class_get: Some(class_get as *const () as usize),
            mono_class_get_image: Some(class_get_image as *const () as usize),
            mono_image_get_name: Some(image_get_name as *const () as usize),
            mono_class_get_namespace: Some(class_get_namespace as *const () as usize),
            mono_class_get_name: Some(class_get_name as *const () as usize),
            mono_class_get_methods: Some(class_get_methods as *const () as usize),
            mono_method_full_name: Some(method_full_name as *const () as usize),
            mono_method_signature: Some(method_signature as *const () as usize),
            mono_signature_get_param_count: Some(signature_get_param_count as *const () as usize),
            mono_signature_get_params: Some(signature_get_params as *const () as usize),
            mono_type_get_name: Some(type_get_name as *const () as usize),
            mono_compile_method: Some(compile_method as *const () as usize),
        }
    }
}

#[test]
fn mono_loop_enumerates_the_fake_runtime() {
    let hps = fake_mono::full_apis();
    let entries = unsafe { mono_loop_all_methods(&hps, None) };
    assert_eq!(
        entries,
        vec![(
            fake_mono::COMPILED,
            "Assembly-CSharp:Assets.Scripts:Foo:Bar:1".to_string()
        )]
    );
}

#[test]
fn mono_loop_degrades_per_call_like_safefptr() {
    let mut apis = fake_mono::full_apis();
    apis.mono_thread_detach = None;
    let entries = unsafe { mono_loop_all_methods(&apis, None) };
    assert_eq!(entries.len(), 1);

    let mut apis = fake_mono::full_apis();
    apis.mono_type_get_name = None;
    let entries = unsafe { mono_loop_all_methods(&apis, None) };
    assert!(entries.is_empty());

    let mut apis = fake_mono::full_apis();
    apis.mono_class_get_methods = None;
    let mut logged = Vec::new();
    let entries = unsafe {
        mono_loop_all_methods(
            &apis,
            Some(&mut |line: &str| {
                logged.push(line.to_string());
            }),
        )
    };
    assert!(entries.is_empty());
    assert_eq!(
        logged,
        vec!["Assembly-CSharp:Assets.Scripts:Foo".to_string()]
    );
}

#[test]
fn mono_loop_aborts_only_on_an_unattachable_domain() {
    let mut apis = fake_mono::full_apis();
    apis.mono_get_root_domain = None;
    assert!(unsafe { mono_loop_all_methods(&apis, None) }.is_empty());
    apis = fake_mono::full_apis();
    apis.mono_thread_attach = None;
    assert!(unsafe { mono_loop_all_methods(&apis, None) }.is_empty());
}

mod fake_il2cpp {
    use super::*;

    pub const DOMAIN: usize = 0xd100;
    pub const THREAD: usize = 0xd101;
    pub const ASSEMBLY: usize = 0xa100;
    pub const IMAGE: usize = 0xb100;
    pub const KLASS: usize = 0xe100;

    pub static METHOD_INFO: usize = 0x78000;

    pub static IMAGE_NAME: &[u8] = b"GameAssembly-Data\0";
    pub static NAMESPACE: &[u8] = b"\0";
    pub static CLASS_NAME: &[u8] = b"TextScript\0";
    pub static METHOD_NAME: &[u8] = b"get_Text\0";
    pub static STRING_TYPE: &[u8] = b"System.String\0";

    pub extern "C" fn root_domain() -> usize {
        DOMAIN
    }
    pub extern "C" fn thread_attach(_domain: usize) -> usize {
        THREAD
    }
    pub extern "C" fn thread_detach(_thread: usize) {}
    pub extern "C" fn domain_get_assemblies(_domain: usize, count: *mut usize) -> *mut usize {
        static ASSEMBLIES: [usize; 1] = [ASSEMBLY];
        unsafe { *count = 1 };
        ASSEMBLIES.as_ptr() as *mut usize
    }
    pub extern "C" fn assembly_get_image(_assembly: usize) -> usize {
        IMAGE
    }
    pub extern "C" fn image_get_class_count(_image: usize) -> usize {
        1
    }
    pub extern "C" fn image_get_class(_image: usize, _index: usize) -> usize {
        KLASS
    }
    pub extern "C" fn class_get_image(_klass: usize) -> usize {
        IMAGE
    }
    pub extern "C" fn image_get_name(_image: usize) -> *const u8 {
        IMAGE_NAME.as_ptr()
    }
    pub extern "C" fn class_get_namespace(_klass: usize) -> *const u8 {
        NAMESPACE.as_ptr()
    }
    pub extern "C" fn class_get_name(_klass: usize) -> *const u8 {
        CLASS_NAME.as_ptr()
    }
    pub extern "C" fn class_get_methods(_klass: usize, iter: *mut *mut std::ffi::c_void) -> usize {
        let state = iter as *mut i32;
        if unsafe { *state } == 0 {
            unsafe { *state = 1 };
            &raw const METHOD_INFO as usize
        } else {
            0
        }
    }
    pub extern "C" fn method_get_param_count(_method: usize) -> u32 {
        1
    }
    pub extern "C" fn method_get_param(_method: usize, index: u32) -> usize {
        match index {
            0 => 0xf102,
            _ => 0,
        }
    }
    pub extern "C" fn type_get_name(_ty: usize) -> *const u8 {
        STRING_TYPE.as_ptr()
    }
    pub extern "C" fn method_get_name(_method: usize) -> *const u8 {
        METHOD_NAME.as_ptr()
    }

    pub fn apis_without_class_foreach() -> Il2CppLoopApis {
        Il2CppLoopApis {
            il2cpp_domain_get: Some(root_domain as *const () as usize),
            il2cpp_thread_attach: Some(thread_attach as *const () as usize),
            il2cpp_thread_detach: Some(thread_detach as *const () as usize),
            il2cpp_class_for_each: None,
            il2cpp_domain_get_assemblies: Some(domain_get_assemblies as *const () as usize),
            il2cpp_assembly_get_image: Some(assembly_get_image as *const () as usize),
            il2cpp_image_get_class_count: Some(image_get_class_count as *const () as usize),
            il2cpp_image_get_class: Some(image_get_class as *const () as usize),
            il2cpp_class_get_image: Some(class_get_image as *const () as usize),
            il2cpp_image_get_name: Some(image_get_name as *const () as usize),
            il2cpp_class_get_namespace: Some(class_get_namespace as *const () as usize),
            il2cpp_class_get_name: Some(class_get_name as *const () as usize),
            il2cpp_class_get_methods: Some(class_get_methods as *const () as usize),
            il2cpp_method_get_name: Some(method_get_name as *const () as usize),
            il2cpp_method_get_param_count: Some(method_get_param_count as *const () as usize),
            il2cpp_method_get_param: Some(method_get_param as *const () as usize),
            il2cpp_type_get_name: Some(type_get_name as *const () as usize),
            il2cpp_method_get_return_type: None,
        }
    }
}

#[test]
fn il2cpp_walk_falls_through_to_the_assembly_walk_without_class_foreach() {
    let apis = fake_il2cpp::apis_without_class_foreach();
    let entries = unsafe { il2cpp_loop_all_methods(&apis, 0x70000, None) };
    assert_eq!(entries, vec![(1, fake_il2cpp::METHOD_INFO)]);
}

#[test]
fn il2cpp_walk_degrades_per_call_in_show_mode() {
    let mut apis = fake_il2cpp::apis_without_class_foreach();
    apis.il2cpp_method_get_param_count = None;
    let mut logged = Vec::new();
    let entries = unsafe {
        il2cpp_loop_all_methods(
            &apis,
            0x70000,
            Some(&mut |line: &str| {
                logged.push(line.to_string());
            }),
        )
    };
    assert!(entries.is_empty());
    assert_eq!(
        logged,
        vec![
            "GameAssembly-Data::TextScript".to_string(),
            "8000 get_Text ()".to_string(),
        ]
    );
}
