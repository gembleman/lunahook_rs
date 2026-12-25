use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

fn place_near_call(bytes: &mut [u8], base: usize, call_offset: usize, target: usize) {
    bytes[call_offset] = 0xe8;
    let rel = (target as u32).wrapping_sub((base + call_offset + 5) as u32);
    bytes[call_offset + 1..call_offset + 5].copy_from_slice(&rel.to_le_bytes());
}

const SCENARIO_FLAG: usize = ARG_OFFS;
const NAME_FLAG: usize = ARG_NAME_OFFS;
const SCENARIO_TEXT: usize = ARG_OFFS + ARG_TEXT_OFFS;
const NAME_TEXT: usize = ARG_NAME_OFFS + ARG_TEXT_OFFS;

fn alloc_low_committed(size: usize) -> usize {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };

    let mut mapped: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut hint = 0x1_0000usize;
    while hint < 0x8000_0000 && mapped.is_null() {
        mapped = unsafe {
            VirtualAlloc(
                hint as *const core::ffi::c_void,
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        hint += 0x1_0000;
    }
    mapped as usize
}

#[test]
fn detect_matches_type1_files() {
    let input =
        DetectionEvidence::new(Architecture::X86, vec!["data.arc", "mes.arc", "effect.arc"]);
    assert_eq!(ElfAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_matches_type2_files() {
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "script.scx",
            "data/cg/cg.bin",
            "data/cg/cg.pak",
            "data/cg/hiz/a.hiz",
        ],
    );
    assert_eq!(ElfAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_matches_ai5win_files() {
    let input =
        DetectionEvidence::new(Architecture::X86, vec!["Ai5win.exe", "data.arc", "mes.arc"]);
    assert_eq!(ElfAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_rejects_unrelated_files() {
    let input = DetectionEvidence::new(Architecture::X86, vec!["game.exe", "data.pak"]);
    assert_eq!(ElfAdapter.detect(&input), DetectionResult::NoMatch);
}

#[test]
fn insert_elf_walks_back_to_push_ebp_with_special_text_fun() {
    let base = 0x00400000usize;
    let sig = [
        0x75, 0x0f, 0x8b, 0x45, 0x08, 0x8b, 0x48, 0x04, 0x8b, 0x91, 0x90, 0x00, 0x00, 0x00,
    ];
    let mut bytes = vec![0x90; 0x120];
    bytes[0xec] = 0x55;
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0xec);
    assert_eq!(candidates[0].config.name, "Elf");
    assert!(candidates[0].config.text_fun.is_some());
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
}

fn place_aiwin6_pattern(bytes: &mut [u8], offset: usize, modrm: u8, target: u32) {
    bytes[offset] = 0x0f;
    bytes[offset + 1] = 0xb7;
    bytes[offset + 2] = modrm;
    bytes[offset + 3..offset + 7].copy_from_slice(&target.to_le_bytes());
}

#[test]
fn aiwin6_hooks_at_funcstart_on_valid_match() {
    let base = 0x00400000usize;
    let target = (base + 0x100) as u32;
    let mut bytes = vec![0x90; 0x200];
    bytes[0x10] = 0x55;
    bytes[0x11] = 0x8b;
    bytes[0x12] = 0xec;
    place_aiwin6_pattern(&mut bytes, 0x20, 0x05, target);
    bytes[0x100..0x104].copy_from_slice(&0x7581u32.to_le_bytes());
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10);
    assert_eq!(candidates[0].config.name, "aiwin6");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(!hp.flags.contains(HookType::NO_CONTEXT));
}

#[test]
fn aiwin6_reads_disp32_value_from_readable_main_ranges() {
    let code_base = 0x00400000usize;
    let data_base = 0x00500000usize;
    let mut code_bytes = vec![0x90; 0x200];
    code_bytes[0x10] = 0x55;
    code_bytes[0x11] = 0x8b;
    code_bytes[0x12] = 0xec;
    place_aiwin6_pattern(&mut code_bytes, 0x20, 0x05, data_base as u32);
    let code_range = executable(code_bytes, code_base);

    let mut data_bytes = vec![0u8; 0x10];
    data_bytes[0..4].copy_from_slice(&0x7581u32.to_le_bytes());
    let data_range = ScanRange::new(data_base, data_bytes, false).expect("range");

    let input = ScanEvidence::new(Architecture::X86, vec![code_range.clone()])
        .with_readable_main_ranges(vec![code_range, data_range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, code_base + 0x10);
    assert_eq!(candidates[0].config.name, "aiwin6");
}

#[test]
fn aiwin6_skips_modrm_mismatch_then_matches_next() {
    let base = 0x00400000usize;
    let target = (base + 0x180) as u32;
    let mut bytes = vec![0x90; 0x200];
    bytes[0x10] = 0x55;
    bytes[0x11] = 0x8b;
    bytes[0x12] = 0xec;
    place_aiwin6_pattern(&mut bytes, 0x20, 0x00, target);
    place_aiwin6_pattern(&mut bytes, 0x40, 0x0d, target);
    bytes[0x180..0x184].copy_from_slice(&0x7581u32.to_le_bytes());
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10);
    assert_eq!(candidates[0].config.name, "aiwin6");
}

#[test]
fn aiwin6_skips_disp32_out_of_range_then_matches_next() {
    let base = 0x00400000usize;
    let target = (base + 0x180) as u32;
    let mut bytes = vec![0x90; 0x200];
    bytes[0x10] = 0x55;
    bytes[0x11] = 0x8b;
    bytes[0x12] = 0xec;
    place_aiwin6_pattern(&mut bytes, 0x20, 0x05, 0);
    place_aiwin6_pattern(&mut bytes, 0x40, 0x05, target);
    bytes[0x180..0x184].copy_from_slice(&0x7581u32.to_le_bytes());
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10);
    assert_eq!(candidates[0].config.name, "aiwin6");
}

#[test]
fn aiwin6_skips_value_mismatch_then_matches_next() {
    let base = 0x00400000usize;
    let target1 = (base + 0x180) as u32;
    let target2 = (base + 0x190) as u32;
    let mut bytes = vec![0x90; 0x200];
    bytes[0x10] = 0x55;
    bytes[0x11] = 0x8b;
    bytes[0x12] = 0xec;
    place_aiwin6_pattern(&mut bytes, 0x20, 0x05, target1);
    bytes[0x180..0x184].copy_from_slice(&0x1234u32.to_le_bytes());
    place_aiwin6_pattern(&mut bytes, 0x40, 0x05, target2);
    bytes[0x190..0x194].copy_from_slice(&0x7581u32.to_le_bytes());
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10);
    assert_eq!(candidates[0].config.name, "aiwin6");
}

#[test]
fn aiwin6_no_match_when_all_candidates_fail() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90; 0x200];
    bytes[0x10] = 0x55;
    bytes[0x11] = 0x8b;
    bytes[0x12] = 0xec;
    place_aiwin6_pattern(&mut bytes, 0x20, 0x00, (base + 0x180) as u32);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    assert_eq!(res, DiscoveryResult::NoMatch);
}

#[test]
fn insert_elf_hook_success_shadows_aiwin6_in_chain_order() {
    let base = 0x00400000usize;
    let insert_elf_sig = [
        0x75, 0x0f, 0x8b, 0x45, 0x08, 0x8b, 0x48, 0x04, 0x8b, 0x91, 0x90, 0x00, 0x00, 0x00,
    ];
    let target = (base + 0x180) as u32;
    let mut bytes = vec![0x90; 0x300];
    bytes[0xec] = 0x55;
    bytes[0x100..0x100 + insert_elf_sig.len()].copy_from_slice(&insert_elf_sig);
    bytes[0x10] = 0x55;
    bytes[0x11] = 0x8b;
    bytes[0x12] = 0xec;
    place_aiwin6_pattern(&mut bytes, 0x20, 0x05, target);
    bytes[0x180..0x184].copy_from_slice(&0x7581u32.to_le_bytes());
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Elf");
    assert!(candidates.iter().all(|c| c.config.name != "aiwin6"));
}

#[test]
fn elf4_hooks_match_plus_four_on_esi() {
    let base = 0x00400000usize;
    let sig = [
        0x72, 0x02, 0x8b, 0x36, 0x8a, 0x0e, 0x84, 0xc9, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x8d,
        0x57, 0x10, 0x8d, 0x5f, 0x20, 0x8b, 0xff, 0x80, 0xf9, 0x81, 0x72, 0x05, 0x80, 0xf9, 0x9f,
        0x76, 0x07, 0x8d, 0x41, 0x20, 0x3c, 0x0f, 0x77, 0x0a,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x40..0x40 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x44);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Esi.reg_offset());
}

#[test]
fn nvxijiazu_data_indirect_through_esp() {
    let base = 0x00400000usize;
    let sig = [
        0x55, 0x8b, 0xec, 0x51, 0x53, 0x56, 0x8b, 0xf1, 0x66, 0xc7, 0x45, 0xfd, 0x00, 0x00, 0x66,
        0x8b, 0x4d, 0x10, 0x66, 0x8b, 0xd1, 0x66, 0xc1, 0xea, 0x08, 0x80, 0xfa, 0x81, 0x72, 0x05,
        0x80, 0xfa, 0x9f, 0x76, 0x04,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x10..0x10 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Esp.reg_offset());
    assert_eq!(hp.index, 0x10);
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
}

#[test]
fn aijiemei4dl_sets_split_on_stack_six() {
    let base = 0x00400000usize;
    let sig = [
        0x55, 0x8b, 0xec, 0x83, 0xec, 0x14, 0x53, 0x56, 0x8b, 0xf1, 0x8b, 0x4d, 0x08, 0x57, 0x8a,
        0x11, 0x88, 0x55, 0xff, 0x80, 0xfa, 0x81, 0x72, 0x05, 0x80, 0xfa, 0x9f, 0x76, 0x08, 0x8a,
        0xc2, 0x04, 0x20, 0x3c, 0x0f, 0x77, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00,
    ];
    let mut bytes = vec![0x90; 0x100];
    bytes[0x20..0x20 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x20);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert_eq!(hp.split, 24);
    assert!(hp.flags.contains(HookType::USING_SPLIT));
}

fn malunohuanzhe_sig_bytes() -> [u8; 56] {
    [
        0x8b, 0x4e, 0x20, 0x83, 0xf9, 0x10, 0x72, 0x05, 0x8b, 0x46, 0x0c, 0xeb, 0x03, 0x8d, 0x46,
        0x0c, 0x80, 0x3c, 0x18, 0x00, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x83, 0xf9, 0x10, 0x72,
        0x05, 0x8b, 0x46, 0x0c, 0xeb, 0x03, 0x8d, 0x46, 0x0c, 0x8a, 0x04, 0x18, 0x3c, 0x81, 0x72,
        0x04, 0x3c, 0x9f, 0x76, 0x06, 0x04, 0x20, 0x3c, 0x0f, 0x77, 0x0a,
    ]
}

#[test]
fn malunohuanzhe_hooks_at_funcstart_when_both_estimates_agree() {
    let base = 0x00400000usize;
    let sig = malunohuanzhe_sig_bytes();
    let mut bytes = vec![0x90; 0x200];
    bytes[0x10] = 0x55;
    bytes[0x11] = 0x8b;
    bytes[0x12] = 0xec;
    bytes[0x13..0x13 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10);
    assert_eq!(candidates[0].config.name, "elf5");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::EMBED_ABLE));
    assert!(hp.flags.contains(HookType::EMBED_DYNA_SJIS));
    assert!(candidates[0].config.text_fun.is_some());
    assert!(candidates[0].config.embed_fun().is_some());
}

#[test]
fn malunohuanzhe_skips_when_no_push_ebp_prologue_precedes_match() {
    let base = 0x00400000usize;
    let sig = malunohuanzhe_sig_bytes();
    let mut bytes = vec![0x90; 0x200];
    bytes[0x13..0x13 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    assert_eq!(res, DiscoveryResult::NoMatch);
}

#[test]
fn elf5_config_has_embed_write_back_registered() {
    assert!(HookConfig::elf_malunohuanzhe().embed_fun().is_some());
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"elf5"));
}

#[test]
fn malunohuanzhe_text_fun_and_embed_callback_round_trip() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };

    let a2 = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(a2, 0);

    let text_union_addr = a2 + TEXT_UNION_OFFSET_IN_ARG;
    let text = b"hi\0";
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), text_union_addr as *mut u8, text.len()) };
    unsafe { *((text_union_addr + TEXT_UNION_SIZE_OFFSET) as *mut u32) = 2 };
    unsafe { *((text_union_addr + TEXT_UNION_CAPACITY_OFFSET) as *mut u32) = 2 };

    let mut stack = [0usize; 2];
    stack[1] = a2;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    malunohuanzhe_text_fun(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hi");

    let write = elf5_embed_callback(&HookConfig::elf_malunohuanzhe(), &context, b"yo\0")
        .expect("embed result");
    assert_eq!(
        write.ops,
        vec![
            crate::engine::config::EmbedOp::InPlace {
                address: text_union_addr,
                bytes: b"yo\0".to_vec(),
            },
            crate::engine::config::EmbedOp::InPlace {
                address: text_union_addr + 0x10,
                bytes: {
                    let mut bytes = 2usize.to_ne_bytes().to_vec();
                    bytes.extend_from_slice(&2usize.to_ne_bytes());
                    bytes
                },
            },
        ]
    );

    unsafe { VirtualFree(a2 as *mut _, 0, MEM_RELEASE) };
}

#[test]
fn avking_hooks_in_place() {
    let base = 0x00400000usize;
    let avking_sig = [
        0x83, 0x3d, 0x10, 0x00, 0x00, 0x00, 0x01, 0x0f, 0x85, 0x00, 0x00, 0x00, 0x00, 0xa1, 0x00,
        0x00, 0x00, 0x00, 0x8b, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x04, 0x88, 0x85, 0xc0, 0x74,
        0x02, 0x50, 0xe8, 0x00, 0x00, 0x00, 0x00,
    ];

    let mut bytes = vec![0x90; 0x120];
    bytes[0x30..0x30 + avking_sig.len()].copy_from_slice(&avking_sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = avking(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x30);
    assert_eq!(candidates[0].config.name, "elf6");
}

#[test]
fn discover_does_not_find_avking_signature() {
    let base = 0x00400000usize;
    let avking_sig = [
        0x83, 0x3d, 0x10, 0x00, 0x00, 0x00, 0x01, 0x0f, 0x85, 0x00, 0x00, 0x00, 0x00, 0xa1, 0x00,
        0x00, 0x00, 0x00, 0x8b, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x04, 0x88, 0x85, 0xc0, 0x74,
        0x02, 0x50, 0xe8, 0x00, 0x00, 0x00, 0x00,
    ];

    let mut bytes = vec![0x90; 0x120];
    bytes[0x30..0x30 + avking_sig.len()].copy_from_slice(&avking_sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    assert_eq!(res, DiscoveryResult::NoMatch);
}

#[test]
fn scenario_hook_elf_discovers_a_b_pair_via_near_call() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x00u8; 0x600];

    bytes[0xfc..0x100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    let sig: [u8; 14] = [
        0x75, 0x0f, 0x8b, 0x45, 0x08, 0x8b, 0x48, 0x04, 0x8b, 0x91, 0x90, 0x00, 0x00, 0x00,
    ];
    bytes[0x160..0x160 + sig.len()].copy_from_slice(&sig);
    let func_addr = base + 0x100;

    place_near_call(&mut bytes, base, 0x300, func_addr);

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x300);
    assert_eq!(candidates[0].config.name, "EmbedElf");
    assert_eq!(candidates[1].address, base + 0x300 + 5);
    assert_eq!(candidates[1].config.name, "EmbedElf");

    let hp_a = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp_a.flags.contains(HookType::USING_STRING));
    assert!(hp_a.flags.contains(HookType::EMBED_ABLE));
    assert!(hp_a.flags.contains(HookType::EMBED_DYNA_SJIS));
    assert!(hp_a.flags.contains(HookType::NO_CONTEXT));

    let hp_b = candidates[1]
        .config
        .hook_param(candidates[1].address)
        .unwrap();
    assert_eq!(hp_b.flags, hp_a.flags);
}

#[test]
fn embed_elf_scenario_branch_saves_pointer_and_restores_on_after_hook() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };

    let arg = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(arg, 0);
    let scene_text = alloc_low_committed(0x1000);
    assert_ne!(scene_text, 0);
    assert!(scene_text <= u32::MAX as usize);

    unsafe {
        *((arg + SCENARIO_FLAG) as *mut u32) = 0;
        *((arg + NAME_FLAG) as *mut u32) = 1;
        *((arg + SCENARIO_TEXT) as *mut u32) = scene_text as u32;
    }
    let text = b"hello\0";
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), scene_text as *mut u8, text.len()) };

    let mut stack = [0usize; 1];
    stack[0] = arg;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    embed_elf_hook_before(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hello");
    assert_eq!(split, Some(1));

    let text_field_addr = arg + SCENARIO_TEXT;
    let original_field = crate::engine::safe_read::bytes(text_field_addr, 4).unwrap();

    let write = embed_elf_embed_callback(&HookConfig::embed_elf_before(), &context, b"yo\0")
        .expect("embed result");
    match &write.ops[..] {
        [
            crate::engine::config::EmbedOp::PointerToMemory {
                slot_address,
                buffer,
            },
        ] => {
            assert_eq!(*slot_address, text_field_addr);
            assert_eq!(buffer, b"yo\0");
        }
        other => panic!("expected single PointerToMemory op, got {other:?}"),
    }

    let fake_new_address: u32 = 0x1234_5678;
    assert!(crate::engine::safe_write::bytes(
        text_field_addr,
        &fake_new_address.to_ne_bytes()
    ));
    assert_ne!(
        crate::engine::safe_read::bytes(text_field_addr, 4).unwrap(),
        original_field
    );

    embed_elf_hook_after(
        &context,
        &HookParam::new(0),
        &mut FilterBuffer::new(),
        &mut None,
    );
    assert_eq!(
        crate::engine::safe_read::bytes(text_field_addr, 4).unwrap(),
        original_field
    );

    unsafe {
        VirtualFree(arg as *mut _, 0, MEM_RELEASE);
        VirtualFree(scene_text as *mut _, 0, MEM_RELEASE);
    }
}

#[test]
fn embed_elf_scenario_branch_skips_when_text_pointer_unreadable() {
    let mut arg_buf = [0u8; 0x30];
    arg_buf[SCENARIO_TEXT..SCENARIO_TEXT + 4].copy_from_slice(&4u32.to_le_bytes());
    let arg = arg_buf.as_mut_ptr() as usize;

    let mut stack = [0usize; 1];
    stack[0] = arg;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    embed_elf_hook_before(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert!(buffer.is_empty());

    assert!(embed_elf_embed_callback(&HookConfig::embed_elf_before(), &context, b"yo\0").is_none());
}

#[test]
fn embed_elf_name_branch_writes_in_place_with_zero_padding() {
    let mut arg_buf = [0u8; 0x40];
    arg_buf[SCENARIO_FLAG..SCENARIO_FLAG + 4].copy_from_slice(&1u32.to_le_bytes());
    arg_buf[NAME_TEXT..NAME_TEXT + 6].copy_from_slice(b"Alice\0");
    let arg = arg_buf.as_mut_ptr() as usize;

    let mut stack = [0usize; 1];
    stack[0] = arg;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    embed_elf_hook_before(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"Alice");
    assert_eq!(split, Some(2));

    let name_text_addr = arg + NAME_TEXT;

    let write = embed_elf_embed_callback(&HookConfig::embed_elf_before(), &context, b"Bo\0")
        .expect("embed result");
    match &write.ops[..] {
        [crate::engine::config::EmbedOp::InPlace { address, bytes }] => {
            assert_eq!(*address, name_text_addr);
            assert_eq!(bytes, b"Bo\0\0\0");
        }
        other => panic!("expected single InPlace op, got {other:?}"),
    }

    let write2 =
        embed_elf_embed_callback(&HookConfig::embed_elf_before(), &context, b"Alexandra\0")
            .expect("embed result");
    match &write2.ops[..] {
        [crate::engine::config::EmbedOp::InPlace { address, bytes }] => {
            assert_eq!(*address, name_text_addr);
            assert_eq!(bytes, b"Alexa");
        }
        other => panic!("expected single InPlace op, got {other:?}"),
    }
}

#[test]
fn embed_elf_returns_nothing_when_both_flags_nonzero() {
    let mut arg_buf = [0u8; 0x40];
    arg_buf[SCENARIO_FLAG..SCENARIO_FLAG + 4].copy_from_slice(&1u32.to_le_bytes());
    arg_buf[NAME_FLAG..NAME_FLAG + 4].copy_from_slice(&1u32.to_le_bytes());
    let arg = arg_buf.as_mut_ptr() as usize;

    let mut stack = [0usize; 1];
    stack[0] = arg;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    embed_elf_hook_before(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert!(buffer.is_empty());
    assert_eq!(split, None);

    assert!(embed_elf_embed_callback(&HookConfig::embed_elf_before(), &context, b"yo\0").is_none());
}

#[test]
fn embed_elf_config_has_embed_write_back_registered() {
    assert!(HookConfig::embed_elf_before().embed_fun().is_some());
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"EmbedElf"));
    assert_eq!(
        HookConfig::embed_elf_before().embed_hook_font(),
        crate::embed::HookFontType::F_TEXTOUT_A
    );
    assert_eq!(
        HookConfig::embed_elf_after().embed_hook_font(),
        crate::embed::HookFontType::F_TEXTOUT_A
    );
}

#[test]
fn is_ai5win_requires_all_three_pieces_of_evidence() {
    let all = DetectionEvidence::new(Architecture::X86, vec!["Ai5win.exe", "data.arc", "mes.arc"]);
    assert!(is_ai5win(&all));

    let misc_variant = DetectionEvidence::new(
        Architecture::X86,
        vec!["Ai5win.exe", "MISC\\data.arc", "MISC\\mes.arc"],
    );
    assert!(is_ai5win(&misc_variant));

    let missing_exe = DetectionEvidence::new(Architecture::X86, vec!["data.arc", "mes.arc"]);
    assert!(!is_ai5win(&missing_exe));

    let missing_mes = DetectionEvidence::new(Architecture::X86, vec!["Ai5win.exe", "data.arc"]);
    assert!(!is_ai5win(&missing_mes));

    let missing_data = DetectionEvidence::new(Architecture::X86, vec!["Ai5win.exe", "mes.arc"]);
    assert!(!is_ai5win(&missing_data));
}

#[test]
fn elf_type_matches_check_by_target_order() {
    let type1 =
        DetectionEvidence::new(Architecture::X86, vec!["data.arc", "mes.arc", "effect.arc"]);
    assert_eq!(elf_type(&type1), 1);

    let type1_awf =
        DetectionEvidence::new(Architecture::X86, vec!["data.arc", "mes.arc", "effect.awf"]);
    assert_eq!(elf_type(&type1_awf), 1);

    let type2 = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "script.scx",
            "data/cg/cg.bin",
            "data/cg/cg.pak",
            "data/cg/hiz/a.hiz",
        ],
    );
    assert_eq!(elf_type(&type2), 2);

    let neither = DetectionEvidence::new(Architecture::X86, vec!["unrelated.exe"]);
    assert_eq!(elf_type(&neither), 0);

    let both = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "data.arc",
            "mes.arc",
            "effect.arc",
            "script.scx",
            "data/cg/cg.bin",
            "data/cg/cg.pak",
            "data/cg/hiz/a.hiz",
        ],
    );
    assert_eq!(elf_type(&both), 1);

    let ai5win_only =
        DetectionEvidence::new(Architecture::X86, vec!["Ai5win.exe", "data.arc", "mes.arc"]);
    assert_eq!(elf_type(&ai5win_only), 0);
}

#[test]
fn elf2_hooks_after_secondary_signature_when_found_in_back_window() {
    let base = 0x00400000usize;
    let primary = [
        0x66, 0x8b, 0x8e, 0x00, 0x00, 0x00, 0x00, 0x66, 0x8b, 0x96, 0x00, 0x00, 0x00, 0x00, 0x66,
        0x01, 0x8e, 0x00, 0x00, 0x00, 0x00, 0x66, 0x89, 0x96, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x06,
        0x6a, 0x00, 0x8b, 0xce, 0xff, 0x50, 0x08, 0x84, 0xc0,
    ];
    let secondary = [
        0x66, 0x33, 0xdb, 0x6a, 0x01, 0x8a, 0xd8, 0x8b, 0x06, 0x8b, 0xce, 0xff, 0x50, 0x08, 0x33,
        0xc9, 0x33, 0xd2, 0x8a, 0xe8, 0x0b, 0xd9,
    ];
    let mut bytes = vec![0x90u8; 0x300];
    let secondary_off = 0x180;
    bytes[secondary_off..secondary_off + secondary.len()].copy_from_slice(&secondary);
    let primary_off = 0x200;
    bytes[primary_off..primary_off + primary.len()].copy_from_slice(&primary);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf2(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0].address,
        base + secondary_off + secondary.len()
    );
    assert_eq!(candidates[0].config, HookConfig::elf2());
}

#[test]
fn elf2_falls_back_to_primary_match_end_without_secondary_signature() {
    let base = 0x00400000usize;
    let primary = [
        0x66, 0x8b, 0x8e, 0x00, 0x00, 0x00, 0x00, 0x66, 0x8b, 0x96, 0x00, 0x00, 0x00, 0x00, 0x66,
        0x01, 0x8e, 0x00, 0x00, 0x00, 0x00, 0x66, 0x89, 0x96, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x06,
        0x6a, 0x00, 0x8b, 0xce, 0xff, 0x50, 0x08, 0x84, 0xc0,
    ];
    let mut bytes = vec![0x90u8; 0x100];
    let primary_off = 0x40;
    bytes[primary_off..primary_off + primary.len()].copy_from_slice(&primary);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf2(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + primary_off + primary.len());
    assert_eq!(candidates[0].config, HookConfig::elf2());
}

#[test]
fn elf2_attach_function_hooks_one_byte_after_match() {
    let base = 0x00400000usize;
    let sig = [0x53, 0x8a, 0x1c, 0x02, 0x8b, 0x54, 0x24, 0x08, 0x03, 0xc2];
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x20..0x20 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf2_attach_function(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x21);
    assert_eq!(candidates[0].config, HookConfig::elf_special2());
    assert!(candidates[0].config.text_fun.is_some());
}

#[test]
fn is_shiftjis_word_checks_lead_and_trail_ranges() {
    assert!(is_shiftjis_word(u16::from_le_bytes([0x82, 0xa0])));
    assert!(!is_shiftjis_word(u16::from_le_bytes([0x20, 0xa0])));
    assert!(!is_shiftjis_word(u16::from_le_bytes([0x82, 0x00])));
}

#[test]
fn special_hook_elf2_fills_buffer_for_valid_shiftjis_word() {
    let addr = alloc_low_committed(0x1000);
    assert_ne!(addr, 0);
    unsafe {
        *(addr as *mut u8) = 0x82;
        *((addr + 1) as *mut u8) = 0xa0;
    }

    let mut stack = [0usize; 2];
    stack[1] = 7;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    #[cfg(target_arch = "x86")]
    {
        context.eax = addr;
        context.edx = 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rax = addr;
        context.rdx = 0;
    }

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    special_hook_elf2(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), &[0x82, 0xa0]);
    assert_eq!(split, Some(7));
}

#[test]
fn special_hook_elf2_skips_invalid_shiftjis_word() {
    let addr = alloc_low_committed(0x1000);
    assert_ne!(addr, 0);
    unsafe {
        *(addr as *mut u8) = 0x20;
        *((addr + 1) as *mut u8) = 0x00;
    }

    let mut stack = [0usize; 2];
    stack[1] = 7;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    #[cfg(target_arch = "x86")]
    {
        context.eax = addr;
        context.edx = 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rax = addr;
        context.rdx = 0;
    }

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    special_hook_elf2(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert!(buffer.is_empty());
    assert_eq!(split, None);
}

#[test]
fn elf_h1_hooks_at_the_call_opcode_byte() {
    let base = 0x00400000usize;
    let sig = [
        0x33, 0xff, 0x8b, 0x06, 0x8b, 0xce, 0x6a, 0x01, 0x8b, 0x40, 0x08, 0xff, 0xd0, 0x0f, 0xb6,
        0xc0, 0x8b, 0xce, 0x66, 0xc1, 0xe0, 0x08, 0x0f, 0xb7, 0xc0, 0x89, 0x45, 0xfc, 0x8b, 0x06,
        0x6a, 0x01, 0x8b, 0x40, 0x08, 0xff, 0xd0, 0x0f, 0xb6, 0xc0, 0x8b, 0xce, 0x66, 0x09, 0x45,
        0xfc, 0xff, 0x75, 0xfc, 0xe8,
    ];
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x10..0x10 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf_h1(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10 + sig.len() - 1);
    assert_eq!(candidates[0].config, HookConfig::elf_h1());
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
    assert_eq!(hp.index, -4);
}

fn elf_h2_sig_bytes() -> [u8; 65] {
    [
        0x33, 0xc5, 0x89, 0x45, 0xfc, 0x8a, 0x81, 0x00, 0x00, 0x00, 0x00, 0x84, 0xc0, 0x75, 0x0e,
        0x8b, 0x81, 0x00, 0x00, 0x00, 0x00, 0x03, 0x81, 0x00, 0x00, 0x00, 0x00, 0xeb, 0x00, 0x3c,
        0x01, 0x75, 0x0e, 0x8b, 0x81, 0x00, 0x00, 0x00, 0x00, 0x03, 0x81, 0x00, 0x00, 0x00, 0x00,
        0xeb, 0x00, 0x3c, 0x02, 0x75, 0x0e, 0x8b, 0x81, 0x00, 0x00, 0x00, 0x00, 0x03, 0x81, 0x00,
        0x00, 0x00, 0x00, 0xeb, 0x00,
    ]
}

#[test]
fn elf_h2_hooks_at_enclosing_aligned_function() {
    let base = 0x00400000usize;
    let sig = elf_h2_sig_bytes();
    let mut bytes = vec![0x90u8; 0x300];
    bytes[0x10c..0x110].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes[0x115..0x115 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf_h2(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x110);
    assert_eq!(candidates[0].config, HookConfig::elf_h2());
}

#[test]
fn elf_all_merges_h1_and_h2_candidates_without_short_circuit() {
    let base = 0x00400000usize;
    let h1_sig = [
        0x33, 0xff, 0x8b, 0x06, 0x8b, 0xce, 0x6a, 0x01, 0x8b, 0x40, 0x08, 0xff, 0xd0, 0x0f, 0xb6,
        0xc0, 0x8b, 0xce, 0x66, 0xc1, 0xe0, 0x08, 0x0f, 0xb7, 0xc0, 0x89, 0x45, 0xfc, 0x8b, 0x06,
        0x6a, 0x01, 0x8b, 0x40, 0x08, 0xff, 0xd0, 0x0f, 0xb6, 0xc0, 0x8b, 0xce, 0x66, 0x09, 0x45,
        0xfc, 0xff, 0x75, 0xfc, 0xe8,
    ];
    let h2_sig = elf_h2_sig_bytes();
    let mut bytes = vec![0x90u8; 0x400];
    bytes[0x10..0x10 + h1_sig.len()].copy_from_slice(&h1_sig);
    bytes[0x30c..0x310].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes[0x315..0x315 + h2_sig.len()].copy_from_slice(&h2_sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf_all(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].config, HookConfig::elf_h1());
    assert_eq!(candidates[1].config, HookConfig::elf_h2());
}

#[test]
fn elf_el_hooks_directly_at_match_address() {
    let base = 0x00400000usize;
    let sig = [
        0x66, 0xc1, 0xe8, 0x08, 0x00, 0x3c, 0x81, 0x72, 0x04, 0x3c, 0x9f, 0x76, 0x08, 0x3c, 0xe0,
        0x72, 0x10, 0x3c, 0xef, 0x77, 0x0c,
    ];
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x40..0x40 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf_el(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x40);
    assert_eq!(candidates[0].config, HookConfig::elf_el());
}

fn elf_deja_sig_bytes() -> [u8; 39] {
    [
        0x66, 0xc1, 0xe8, 0x08, 0x3c, 0x81, 0x57, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x72, 0x04, 0x3c, 0x9f, 0x76, 0x16, 0x3c, 0xe0, 0x72, 0x04, 0x3c, 0xef, 0x76,
        0x0e, 0x3c, 0xfa, 0x72, 0x04, 0x3c, 0xfc, 0x76, 0x06,
    ]
}

#[test]
fn elf_deja_requires_two_distinct_matches_and_hooks_last_enclosing_function() {
    let base = 0x00400000usize;
    let sig = elf_deja_sig_bytes();
    let mut bytes = vec![0x90u8; 0x300];
    bytes[0x40..0x40 + sig.len()].copy_from_slice(&sig);
    bytes[0x1fc..0x200].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf_deja(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200);
    assert_eq!(candidates[0].config, HookConfig::elf_deja());
}

#[test]
fn elf_deja_fails_when_signature_appears_only_once() {
    let base = 0x00400000usize;
    let sig = elf_deja_sig_bytes();
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x40..0x40 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    assert_eq!(elf_deja(&input), DiscoveryResult::NoMatch);
}

#[test]
fn elf2_attach_functions_stops_at_the_first_successful_strategy() {
    let base = 0x00400000usize;
    let elf2_sig = [
        0x66, 0x8b, 0x8e, 0x00, 0x00, 0x00, 0x00, 0x66, 0x8b, 0x96, 0x00, 0x00, 0x00, 0x00, 0x66,
        0x01, 0x8e, 0x00, 0x00, 0x00, 0x00, 0x66, 0x89, 0x96, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x06,
        0x6a, 0x00, 0x8b, 0xce, 0xff, 0x50, 0x08, 0x84, 0xc0,
    ];
    let koihime_sig = [
        0x55, 0x8b, 0xec, 0x83, 0xec, 0x08, 0x89, 0x4d, 0xf8, 0x66, 0x8b, 0x45, 0x08, 0xd0, 0xe4,
        0x2c, 0x1f, 0x78, 0x04, 0x3c, 0x61, 0x14, 0xde, 0x66, 0x05, 0xa1, 0x1f, 0x66, 0x25, 0x7f,
        0x7f, 0x66, 0x89, 0x45, 0xfc, 0x66, 0x8b, 0x45, 0xfc, 0x8b, 0xe5, 0x5d, 0xc2, 0x04, 0x00,
    ];
    let mut bytes = vec![0x90u8; 0x200];
    bytes[0x20..0x20 + elf2_sig.len()].copy_from_slice(&elf2_sig);
    bytes[0x100..0x100 + koihime_sig.len()].copy_from_slice(&koihime_sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf2_attach_functions(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config, HookConfig::elf2());
}

#[test]
fn elf2_attach_functions_falls_through_to_koihime_when_nothing_else_matches() {
    let base = 0x00400000usize;
    let koihime_sig = [
        0x55, 0x8b, 0xec, 0x83, 0xec, 0x08, 0x89, 0x4d, 0xf8, 0x66, 0x8b, 0x45, 0x08, 0xd0, 0xe4,
        0x2c, 0x1f, 0x78, 0x04, 0x3c, 0x61, 0x14, 0xde, 0x66, 0x05, 0xa1, 0x1f, 0x66, 0x25, 0x7f,
        0x7f, 0x66, 0x89, 0x45, 0xfc, 0x66, 0x8b, 0x45, 0xfc, 0x8b, 0xe5, 0x5d, 0xc2, 0x04, 0x00,
    ];
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x20..0x20 + koihime_sig.len()].copy_from_slice(&koihime_sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf2_attach_functions(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config, HookConfig::elf_koihime());
}

#[test]
fn elf2_attach_functions_no_match_when_nothing_found() {
    let base = 0x00400000usize;
    let bytes = vec![0x90u8; 0x100];
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    assert_eq!(elf2_attach_functions(&input), DiscoveryResult::NoMatch);
}

const AI6WIN_SIG: [u8; 40] = [
    0x83, 0xec, 0x14, 0x8b, 0x44, 0x24, 0x18, 0x8a, 0x00, 0x3c, 0x81, 0x53, 0x55, 0x56, 0x57, 0x11,
    0x22, 0x33, 0x44, 0x55, 0x66, 0x72, 0x04, 0x3c, 0x9f, 0x76, 0x06, 0x04, 0x20, 0x3c, 0x0f, 0x77,
    0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x02,
];

#[test]
fn ai6win_hooks_at_match_when_process_name_is_ai6win_exe() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x40..0x40 + AI6WIN_SIG.len()].copy_from_slice(&AI6WIN_SIG);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range])
        .with_process_name(r"C:\sample\ai6win.exe");

    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x40);
    assert_eq!(candidates[0].config.name, "elf7");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(!hp.flags.contains(HookType::NO_CONTEXT));
}

#[test]
fn ai6win_matches_regardless_of_process_name_case() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x40..0x40 + AI6WIN_SIG.len()].copy_from_slice(&AI6WIN_SIG);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range])
        .with_process_name(r"C:\sample\Ai6Win.ExE");

    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "elf7");
}

#[test]
fn ai6win_no_match_for_different_process_name() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x40..0x40 + AI6WIN_SIG.len()].copy_from_slice(&AI6WIN_SIG);
    let range = executable(bytes, base);
    let input =
        ScanEvidence::new(Architecture::X86, vec![range]).with_process_name(r"C:\sample\other.exe");

    assert_eq!(ElfAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn ai6win_no_match_when_process_name_missing() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x40..0x40 + AI6WIN_SIG.len()].copy_from_slice(&AI6WIN_SIG);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    assert_eq!(ElfAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn insert_elf_hook_success_shadows_ai6win_in_chain_order() {
    let base = 0x00400000usize;
    let insert_elf_sig = [
        0x75, 0x0f, 0x8b, 0x45, 0x08, 0x8b, 0x48, 0x04, 0x8b, 0x91, 0x90, 0x00, 0x00, 0x00,
    ];
    let mut bytes = vec![0x90u8; 0x300];
    bytes[0xec] = 0x55;
    bytes[0x100..0x100 + insert_elf_sig.len()].copy_from_slice(&insert_elf_sig);
    bytes[0x40..0x40 + AI6WIN_SIG.len()].copy_from_slice(&AI6WIN_SIG);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range])
        .with_process_name(r"C:\sample\ai6win.exe");

    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Elf");
    assert!(candidates.iter().all(|c| c.config.name != "elf7"));
}

fn place_hyakki_symbol(bytes: &mut [u8], offset: usize) {
    bytes[offset..offset + 13].copy_from_slice(&[
        0x81, 0x76, 0x81, 0x78, 0x81, 0x7a, 0x81, 0x45, 0x81, 0x48, 0x81, 0x49, 0x00,
    ]);
}

fn place_hyakki_code_pattern(bytes: &mut [u8], offset: usize, addr: u32) {
    bytes[offset..offset + 8].copy_from_slice(&[0x66, 0xc1, 0xc0, 0x08, 0xf3, 0x0f, 0x7e, 0x05]);
    bytes[offset + 8..offset + 12].copy_from_slice(&addr.to_le_bytes());
    bytes[offset + 12] = 0x57;
}

#[test]
fn hyakki_hooks_at_enclosing_function_on_valid_match() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x400];
    place_hyakki_symbol(&mut bytes, 0x50);
    let symbol_addr = (base + 0x50) as u32;
    bytes[0x20c..0x210].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    place_hyakki_code_pattern(&mut bytes, 0x215, symbol_addr);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x210);
    assert_eq!(candidates[0].config.name, "Elf8");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::CODEC_ANSI_BE));
}

#[test]
fn hyakki_no_match_when_symbol_missing_terminator() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x40];
    place_hyakki_symbol(&mut bytes, 0x10);
    bytes[0x10 + 12] = 0xff;
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    assert_eq!(ElfAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn hyakki_no_match_when_code_pattern_address_differs() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x400];
    place_hyakki_symbol(&mut bytes, 0x50);
    let wrong_addr = (base + 0x160) as u32;
    bytes[0x20c..0x210].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    place_hyakki_code_pattern(&mut bytes, 0x215, wrong_addr);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    assert_eq!(ElfAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn hyakki_no_match_when_first_match_has_no_enclosing_function() {
    let base1 = 0x00500000usize;
    let base2 = 0x00600000usize;

    let mut bytes1 = vec![0x90u8; 0x40];
    place_hyakki_symbol(&mut bytes1, 0x20);
    let symbol_addr = (base1 + 0x20) as u32;
    place_hyakki_code_pattern(&mut bytes1, 0x2, symbol_addr);
    let range1 = executable(bytes1, base1);

    let mut bytes2 = vec![0x90u8; 0x400];
    bytes2[0x20c..0x210].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    place_hyakki_code_pattern(&mut bytes2, 0x215, symbol_addr);
    let range2 = executable(bytes2, base2);

    let input = ScanEvidence::new(Architecture::X86, vec![range1, range2]);

    assert_eq!(ElfAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn aijiemei4dl_success_shadows_hyakki_in_chain_order() {
    let base = 0x00400000usize;
    let aijiemei4dl_sig = [
        0x55, 0x8b, 0xec, 0x83, 0xec, 0x14, 0x53, 0x56, 0x8b, 0xf1, 0x8b, 0x4d, 0x08, 0x57, 0x8a,
        0x11, 0x88, 0x55, 0xff, 0x80, 0xfa, 0x81, 0x72, 0x05, 0x80, 0xfa, 0x9f, 0x76, 0x08, 0x8a,
        0xc2, 0x04, 0x20, 0x3c, 0x0f, 0x77, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00,
    ];
    let mut bytes = vec![0x90u8; 0x400];
    bytes[0x20..0x20 + aijiemei4dl_sig.len()].copy_from_slice(&aijiemei4dl_sig);

    place_hyakki_symbol(&mut bytes, 0x100);
    let symbol_addr = (base + 0x100) as u32;
    bytes[0x20c..0x210].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    place_hyakki_code_pattern(&mut bytes, 0x215, symbol_addr);

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Elf5");
    assert!(candidates.iter().all(|c| c.config.name != "Elf8"));
}

#[test]
fn hyakki_success_shadows_ai6win_in_chain_order() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x400];
    bytes[0x20..0x20 + AI6WIN_SIG.len()].copy_from_slice(&AI6WIN_SIG);

    place_hyakki_symbol(&mut bytes, 0x100);
    let symbol_addr = (base + 0x100) as u32;
    bytes[0x20c..0x210].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    place_hyakki_code_pattern(&mut bytes, 0x215, symbol_addr);

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range])
        .with_process_name(r"C:\sample\ai6win.exe");
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Elf8");
    assert!(candidates.iter().all(|c| c.config.name != "elf7"));
}

fn elf3_sig_bytes(modrm: u8, jump_distance: u8) -> [u8; 6] {
    [0x83, modrm, 0x14, 0x10, 0x72, jump_distance]
}

#[test]
fn elf3_selects_register_config_per_modrm_and_skips_invalid_jump_distance() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x200];

    let placements: [(usize, u8, u8); 9] = [
        (0x10, 0x7a, 0x02),
        (0x20, 0x7b, 0x04),
        (0x30, 0x79, 0x02),
        (0x40, 0x78, 0x04),
        (0x50, 0x7e, 0x02),
        (0x60, 0x7f, 0x04),
        (0x70, 0x7d, 0x02),
        (0x80, 0x00, 0x04),
        (0x90, 0x7a, 0x05),
    ];
    for (offset, modrm, jump_distance) in placements {
        bytes[offset..offset + 6].copy_from_slice(&elf3_sig_bytes(modrm, jump_distance));
    }
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let res = elf3(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 8);

    let expect = [
        (0x10, HookConfig::elf3_edx()),
        (0x20, HookConfig::elf3_ebx()),
        (0x30, HookConfig::elf3_ecx()),
        (0x40, HookConfig::elf3_eax()),
        (0x50, HookConfig::elf3_esi()),
        (0x60, HookConfig::elf3_edi()),
        (0x70, HookConfig::elf3_ebp()),
        (0x80, HookConfig::elf3_default()),
    ];
    for (candidate, (offset, config)) in candidates.iter().zip(expect) {
        assert_eq!(candidate.address, base + offset);
        assert_eq!(candidate.config, config);
        assert_eq!(candidate.config.name, "elf3");
    }
}

#[test]
fn elf3_no_match_without_signature() {
    let base = 0x00400000usize;
    let bytes = vec![0x90u8; 0x40];
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(elf3(&input), DiscoveryResult::NoMatch);
}

#[test]
fn hyakki_success_shadows_elf3_in_chain_order() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x400];
    bytes[0x20..0x26].copy_from_slice(&elf3_sig_bytes(0x7a, 0x02));

    place_hyakki_symbol(&mut bytes, 0x100);
    let symbol_addr = (base + 0x100) as u32;
    bytes[0x20c..0x210].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    place_hyakki_code_pattern(&mut bytes, 0x215, symbol_addr);

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Elf8");
    assert!(candidates.iter().all(|c| c.config.name != "elf3"));
}

#[test]
fn elf3_success_shadows_ai6win_in_chain_order() {
    let base = 0x00400000usize;
    let mut bytes = vec![0x90u8; 0x400];
    bytes[0x20..0x20 + AI6WIN_SIG.len()].copy_from_slice(&AI6WIN_SIG);
    bytes[0x100..0x106].copy_from_slice(&elf3_sig_bytes(0x7a, 0x02));

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range])
        .with_process_name(r"C:\sample\ai6win.exe");
    let res = ElfAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "elf3");
    assert!(candidates.iter().all(|c| c.config.name != "elf7"));
}

#[test]
fn elf3_text_fun_edx_reads_text_union_from_edx() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };

    let text_union_addr = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(text_union_addr, 0);

    let text = b"hi\0";
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), text_union_addr as *mut u8, text.len()) };
    unsafe { *((text_union_addr + TEXT_UNION_SIZE_OFFSET) as *mut u32) = 2 };
    unsafe { *((text_union_addr + TEXT_UNION_CAPACITY_OFFSET) as *mut u32) = 2 };

    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.edx = text_union_addr;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdx = text_union_addr;
    }

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    elf3_text_fun_edx(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hi");

    unsafe { VirtualFree(text_union_addr as *mut _, 0, MEM_RELEASE) };
}

#[test]
fn elf3_text_fun_default_leaves_buffer_empty() {
    let context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    elf3_text_fun_default(&context, &HookParam::new(0x1234), &mut buffer, &mut split);
    assert!(buffer.is_empty());
}
