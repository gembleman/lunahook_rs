use super::*;
#[cfg(target_arch = "x86")]
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_never_fires_for_resource_string_gate() {
    let input = DetectionEvidence::new(Architecture::X86, vec!["HorkEye.pak", "any.exe"]);
    assert_eq!(HorkEyeAdapter.detect(&input), DetectionResult::NoMatch);
}

#[test]
fn horkeye6_reverse_finds_seh_prologue_with_ansi_be_stack_three() {
    let base = 0x00400000usize;
    let sig = [0x83, 0xc2, 0x6c, 0x52, 0xe8];
    let mut bytes = vec![0x90; 0x200];

    bytes[0x40] = 0x6a;
    bytes[0x41] = 0xff;
    bytes[0x80..0x80 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = HorkEyeAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x40);
    assert_eq!(candidates[0].config.name, "HorkEye6");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 12);
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
}

#[test]
fn horkeye6_backward_window_miss_ignores_distant_seh_prologue() {
    let base = 0x00400000usize;
    let sig = [0x83, 0xc2, 0x6c, 0x52, 0xe8];
    let mut bytes = vec![0x90; 0x2000];

    bytes[0x100] = 0x6a;
    bytes[0x101] = 0xff;
    bytes[0x1800..0x1800 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = HorkEyeAdapter.discover(&input);

    assert_eq!(res, DiscoveryResult::NoMatch);
}

fn horkeye_main_sig_bytes() -> [u8; 15] {
    [
        0x89, 0x6c, 0x24, 0x24, 0x89, 0x74, 0x24, 0x0c, 0x89, 0x4c, 0x24, 0x18, 0x8a, 0x0c, 0x1a,
    ]
}

#[test]
#[allow(unpredictable_function_pointer_comparisons)]
fn discover_finds_horkeye_main_at_addr_offset_twelve() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90; 0x30];
    bytes[0x10..0x10 + 15].copy_from_slice(&horkeye_main_sig_bytes());
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = HorkEyeAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0].address,
        base + 0x10 + HORKEYE_MAIN_ADDR_OFFSET
    );
    assert_eq!(candidates[0].config.name, "HorkEye");

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Ebx.reg_offset());
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::EMBED_DYNA_SJIS));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.flags.contains(HookType::FIXING_SPLIT));
    assert_eq!(
        hp.text_fun,
        Some(horkeye_text_fun as crate::params::TextFun)
    );
    assert_eq!(
        hp.filter_fun,
        Some(horkeye_filter as crate::params::FilterFun)
    );
    assert_eq!(hp.line_separator_units, HORKEYE_LINE_SEPARATOR);
}

#[test]
#[allow(unpredictable_function_pointer_comparisons)]
fn discover_falls_back_to_horkeye2_when_main_signature_is_absent() {
    let base = 0x00500000usize;
    let mut bytes = vec![0x90; 0x40];
    let sig2 = [
        0x83, 0xec, 0x10, 0xa1, 0x11, 0x22, 0x33, 0x44, 0x8b, 0x0d, 0x55, 0x66, 0x77, 0x88, 0x03,
        0xc0,
    ];
    bytes[0x08..0x08 + sig2.len()].copy_from_slice(&sig2);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = HorkEyeAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x08);
    assert_eq!(candidates[0].config.name, "HorkEye2");

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(
        hp.offset,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
            .hook_offset()
            .unwrap()
    );
    assert_eq!(
        hp.text_fun,
        Some(horkeye_offset1_text_fun as crate::params::TextFun)
    );
    assert!(hp.filter_fun.is_none());
}

#[test]
fn discover_finds_horkeye3_signature() {
    let base = 0x00600000usize;
    let mut bytes = vec![0x90; 0x60];
    let sig3: [u8; 31] = [
        0x55, 0x8d, 0xac, 0x24, 0x11, 0x22, 0x33, 0x44, 0x81, 0xec, 0x55, 0x66, 0x77, 0x88, 0x6a,
        0xff, 0x68, 0x99, 0xaa, 0xbb, 0xcc, 0x64, 0xa1, 0x00, 0x00, 0x00, 0x00, 0x50, 0x83, 0xec,
        0x38,
    ];
    bytes[0x10..0x10 + sig3.len()].copy_from_slice(&sig3);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = HorkEyeAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10);
    assert_eq!(candidates[0].config.name, "HorkEye3");
}

#[test]
#[allow(unpredictable_function_pointer_comparisons)]
fn discover_finds_horkeye4_via_better_pattern_in_back_window() {
    let base = 0x00700000usize;
    let mut bytes = vec![0x90; 0x200];
    let better = [
        0x8b, 0x11, 0x22, 0x33, 0xa1, 0x44, 0x55, 0x66, 0x77, 0x83, 0xc4, 0x88, 0x8b, 0x99,
    ];
    bytes[0x30..0x30 + better.len()].copy_from_slice(&better);
    let primary = [0xf7, 0xd8, 0x1b, 0xc0, 0x83, 0xc0, 0x02];
    bytes[0x120..0x120 + primary.len()].copy_from_slice(&primary);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = HorkEyeAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x30);
    assert_eq!(candidates[0].config.name, "HorkEye4");

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Eax.reg_offset());
    assert_eq!(
        hp.text_fun,
        Some(horkeye4_text_fun as crate::params::TextFun)
    );
}

#[test]
fn discover_finds_horkeye4_via_enclosing_function_when_better_pattern_is_absent() {
    let base = 0x00800000usize;
    let mut bytes = vec![0x90; 0x200];
    let primary = [0xf7, 0xd8, 0x1b, 0xc0, 0x83, 0xc0, 0x02];
    bytes[0x120..0x120 + primary.len()].copy_from_slice(&primary);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = HorkEyeAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x120);
    assert_eq!(candidates[0].config.name, "HorkEye4");
}

#[test]
fn trim_prefix_keeps_text_after_ruby_marker() {
    let mut full = b"NAME".to_vec();
    full.extend_from_slice(&RUBY_MARKER);
    full.extend_from_slice(b"hello");
    assert_eq!(horkeye_trim_prefix(&full), b"hello");
}

#[test]
fn trim_prefix_returns_whole_string_without_marker() {
    assert_eq!(horkeye_trim_prefix(b"hello"), b"hello");
}

#[test]
fn trim_prefix_returns_empty_when_marker_is_at_the_very_end() {
    let mut full = b"NAME".to_vec();
    full.extend_from_slice(&RUBY_MARKER);
    assert_eq!(horkeye_trim_prefix(&full), b"");
}

#[test]
fn rebuild_pads_translated_text_with_spaces_up_to_original_length() {
    let original = b"hello world";
    let bytes = horkeye_rebuild(original, b"hi");
    assert_eq!(bytes, b"hi         ".to_vec());
    assert_eq!(bytes.len(), original.len());
}

#[test]
fn rebuild_truncates_translated_text_longer_than_original() {
    let original = b"hi";
    let bytes = horkeye_rebuild(original, b"a very long translation");
    assert_eq!(bytes, b"a ".to_vec());
}

#[test]
fn rebuild_keeps_ruby_prefix_and_prepends_it_to_translation() {
    let mut original = b"NAME".to_vec();
    original.extend_from_slice(&RUBY_MARKER);
    original.extend_from_slice(b"line");
    let bytes = horkeye_rebuild(&original, b"hi");
    let mut expected = b"NAME".to_vec();
    expected.extend_from_slice(&RUBY_MARKER);
    expected.extend_from_slice(b"hi  ");
    assert_eq!(bytes, expected);
}

#[test]
fn rebuild_truncates_translated_bytes_at_first_null_padding() {
    let original = b"hi";
    let mut translated = b"hi".to_vec();
    translated.push(0);
    translated.extend_from_slice(b"garbage");
    let bytes = horkeye_rebuild(original, &translated);
    assert_eq!(bytes, b"hi".to_vec());
}

#[test]
fn filter_removes_text_between_comma_and_ruby_marker_but_keeps_marker() {
    let mut bytes = b"abc,def".to_vec();
    bytes.extend_from_slice(&RUBY_MARKER);
    bytes.extend_from_slice(b"ghi");
    let mut buffer = FilterBuffer::from_vec(bytes);
    horkeye_filter(&mut buffer, &HookParam::new(0));

    let mut expected = b"abc".to_vec();
    expected.extend_from_slice(&RUBY_MARKER);
    expected.extend_from_slice(b"ghi");
    assert_eq!(buffer.as_bytes(), expected.as_slice());
}

#[test]
fn filter_removes_only_the_comma_when_it_immediately_precedes_the_marker() {
    let mut bytes = b",".to_vec();
    bytes.extend_from_slice(&RUBY_MARKER);
    bytes.extend_from_slice(b"ghi");
    let mut buffer = FilterBuffer::from_vec(bytes);
    horkeye_filter(&mut buffer, &HookParam::new(0));

    let mut expected = RUBY_MARKER.to_vec();
    expected.extend_from_slice(b"ghi");
    assert_eq!(buffer.as_bytes(), expected.as_slice());
}

#[test]
fn filter_removes_every_n_marker() {
    let mut buffer = FilterBuffer::from_vec(b"a[n]b[n]c".to_vec());
    horkeye_filter(&mut buffer, &HookParam::new(0));
    assert_eq!(buffer.as_bytes(), b"abc");
}

#[cfg(target_arch = "x86")]
#[test]
fn negative_stack_offsets_read_named_registers_not_the_stack_pointer() {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.eflags = 0x1111_1111;
    context.eax = 0x2222_2222;
    context.ecx = 0x3333_3333;
    context.edx = 0x4444_4444;
    context.ebx = 0x5555_5555;
    context.esp = 0x6666_6666;
    context.ebp = 0x7777_7777;
    context.esi = 0x8888_8888;
    context.edi = 0x9999_9999;
    context.stack = std::ptr::null_mut();

    assert_eq!(read_stack_offset(&context, -1), Some(0x1111_1111));
    assert_eq!(read_stack_offset(&context, -2), Some(0x2222_2222));
    assert_eq!(read_stack_offset(&context, -3), Some(0x3333_3333));
    assert_eq!(read_stack_offset(&context, -4), Some(0x4444_4444));
    assert_eq!(read_stack_offset(&context, -5), Some(0x5555_5555));
    assert_eq!(read_stack_offset(&context, -6), Some(0x6666_6666));
    assert_eq!(read_stack_offset(&context, -7), Some(0x7777_7777));
    assert_eq!(read_stack_offset(&context, -8), Some(0x8888_8888));
    assert_eq!(read_stack_offset(&context, -9), Some(0x9999_9999));
    assert_eq!(read_stack_offset(&context, -10), None);
}

#[cfg(target_arch = "x86")]
#[test]
fn horkeye_main_text_fun_and_embed_callback_round_trip() {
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
    let text = b"hello world\0";
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), address as *mut u8, text.len()) };

    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.ebx = address;

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    horkeye_text_fun(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hello world");

    let write = horkeye_embed_callback(&HookConfig::horkeye_main(), &context, b"hi\0")
        .expect("embed result");
    assert_eq!(
        write.ops,
        vec![EmbedOp::InPlace {
            address,
            bytes: b"hi         ".to_vec(),
        }]
    );

    unsafe { VirtualFree(address as *mut _, 0, MEM_RELEASE) };
}

#[cfg(target_arch = "x86")]
#[test]
fn horkeye4_text_fun_and_embed_callback_round_trip() {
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
    let text = b"hello\0";
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), address as *mut u8, text.len()) };

    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.eax = address;

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    horkeye4_text_fun(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hello");

    let write =
        horkeye4_embed_callback(&HookConfig::horkeye4(), &context, b"hi\0").expect("embed result");
    assert_eq!(
        write.ops,
        vec![EmbedOp::InPlace {
            address,
            bytes: b"hi   ".to_vec(),
        }]
    );

    unsafe { VirtualFree(address as *mut _, 0, MEM_RELEASE) };
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn horkeye_offset1_embed_callback_skips_when_pointer_is_null() {
    let mut slots = [0usize; 4];
    slots[1] = 0;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    assert!(
        horkeye_offset1_embed_callback(&HookConfig::horkeye_offset1("HorkEye2"), &context, b"hi\0")
            .is_none()
    );
}

#[test]
fn embed_fun_names_and_lookup_cover_all_four_horkeye_hooks() {
    for name in ["HorkEye", "HorkEye2", "HorkEye3", "HorkEye4"] {
        assert!(HookConfig::EMBED_FUN_NAMES.contains(&name));
    }

    assert!(HookConfig::horkeye_main().embed_fun().is_some());
    assert!(
        HookConfig::horkeye_offset1("HorkEye2")
            .embed_fun()
            .is_some()
    );
    assert!(
        HookConfig::horkeye_offset1("HorkEye3")
            .embed_fun()
            .is_some()
    );
    assert!(HookConfig::horkeye4().embed_fun().is_some());
}
