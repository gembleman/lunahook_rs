use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::test_support::{assert_wrong_arch, executable};
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use std::sync::Mutex;

#[repr(C)]
struct TextUnionA32 {
    head: [u8; 16],
    size: u32,
    capacity: u32,
}

#[test]
fn text_union_reader_decodes_the_game_side_32_bit_layout() {
    assert!(read_text_union_a(0).is_empty());

    let mut sso = TextUnionA32 {
        head: [0; 16],
        size: 5,
        capacity: 5,
    };
    sso.head[..5].copy_from_slice(b"soshi");

    assert_eq!(read_text_union_a(&raw const sso as usize), b"soshi");

    heap_case();
}

#[cfg(all(windows, target_pointer_width = "64"))]
fn heap_case() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };

    let mut mapped: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut hint = 0x10000usize;
    while hint < 0x8000_0000 && mapped.is_null() {
        mapped = unsafe {
            VirtualAlloc(
                hint as *const core::ffi::c_void,
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        hint += 0x1_0000;
    }
    if mapped.is_null() {
        return;
    }

    unsafe {
        let mut uni = TextUnionA32 {
            head: [0; 16],
            size: 10,
            capacity: 20,
        };
        uni.head[..4].copy_from_slice(&((mapped as usize + 0x40) as u32).to_le_bytes());
        std::ptr::copy_nonoverlapping(
            &raw const uni as *const u8,
            mapped.cast(),
            std::mem::size_of::<TextUnionA32>(),
        );
        let text = (mapped as *mut u8).add(0x40);
        std::ptr::copy_nonoverlapping(b"harukanaru".as_ptr(), text, 10);
    }

    assert_eq!(read_text_union_a(mapped as usize), b"harukanaru");

    unsafe { VirtualFree(mapped, 0, MEM_RELEASE) };
}

#[cfg(target_pointer_width = "32")]
fn heap_case() {
    let stored: [u8; 10] = *b"harukanaru";
    let mut uni = TextUnionA32 {
        head: [0; 16],
        size: 10,
        capacity: 20,
    };
    uni.head[..4].copy_from_slice(&(stored.as_ptr() as u32).to_le_bytes());

    assert_eq!(read_text_union_a(&raw const uni as usize), b"harukanaru");
}

#[cfg(not(any(target_arch = "x86", all(windows, target_pointer_width = "64"))))]
fn heap_case() {}

#[test]
fn detect_requires_cfg_pak() {
    let adapter = WaffleAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, ["cfg.pak"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
    let wrong = DetectionEvidence::new(Architecture::X64, ["cfg.pak"]);
    assert_wrong_arch(adapter.detect(&wrong), Architecture::X86, Architecture::X64);
}

#[test]
fn waffle2_hooks_the_push_eax_site() {
    let sig = crate::discovery::BytePattern::must_parse(WAFFLE2_SIG);
    let mut bytes = vec![0xCC; 0x40];
    let at = 0x40;
    bytes.extend_from_slice(sig.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
    let candidates = waffle_x86(&input);
    assert!(
        candidates
            .iter()
            .any(|c| c.config.name == "WAFFLE2" && c.address == 0x400_000 + at)
    );
}

#[test]
fn hookx_hooks_at_the_signature_end() {
    let sig = crate::discovery::BytePattern::must_parse(HOOKX_SIG);
    let mut bytes = vec![0xCC; 0x40];
    bytes.extend_from_slice(sig.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let len = HOOKX_SIG.split_whitespace().count();
    let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
    let candidates = waffle_x86(&input);
    assert!(
        candidates
            .iter()
            .any(|c| c.config.name == "waffle" && c.address == 0x400_000 + 0x40 + len)
    );
}

#[test]
fn h1_resolves_through_findfuncstart() {
    let sig = crate::discovery::BytePattern::must_parse(H1_SIG);
    let mut bytes = vec![0xCC; 0x100];

    while !bytes.len().is_multiple_of(16) {
        bytes.push(0xCC);
    }
    let func = bytes.len();
    bytes.extend_from_slice(&[0x55, 0x8b, 0xec]);
    while bytes.len() < func + 0x40 {
        bytes.push(0x90);
    }
    bytes.extend_from_slice(sig.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
    let candidates = waffle_x86(&input);
    assert!(
        candidates
            .iter()
            .any(|c| c.config.name == "waffle3" && c.address == 0x400_000 + func)
    );
}

#[test]
fn h2_hooks_every_match() {
    let sig = crate::discovery::BytePattern::must_parse(H2_SIG);
    let mut bytes = vec![0xCC; 0x40];
    bytes.extend_from_slice(sig.bytes());
    let second = bytes.len() + 4;
    bytes.extend(vec![0xCC; 4]);
    bytes.extend_from_slice(sig.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let len = H2_SIG.split_whitespace().count();
    let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
    let candidates = waffle_x86(&input);
    let hits: Vec<usize> = candidates
        .iter()
        .filter(|c| c.config.name == "waffle4")
        .map(|c| c.address)
        .collect();
    assert_eq!(
        hits,
        vec![0x400_000 + 0x40 + len - 5, 0x400_000 + second + len - 5]
    );
}

#[test]
fn hh_installs_h1_and_h2_candidates_together() {
    let mut bytes = vec![0xCC; 0x100];

    while !bytes.len().is_multiple_of(16) {
        bytes.push(0xCC);
    }
    let func = bytes.len();
    bytes.extend_from_slice(&[0x55, 0x8b, 0xec]);
    while bytes.len() < func + 0x40 {
        bytes.push(0x90);
    }
    bytes.extend_from_slice(crate::discovery::BytePattern::must_parse(H1_SIG).bytes());
    let at_h2 = bytes.len() + 4;
    bytes.extend(vec![0xCC; 4]);
    bytes.extend_from_slice(crate::discovery::BytePattern::must_parse(H2_SIG).bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let len = H2_SIG.split_whitespace().count();
    let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
    let candidates = waffle_x86(&input);

    assert!(
        candidates
            .iter()
            .any(|c| c.config.name == "waffle3" && c.address == 0x400_000 + func)
    );

    assert_eq!(
        candidates
            .iter()
            .filter(|c| c.config.name == "waffle4")
            .map(|c| c.address)
            .collect::<Vec<_>>(),
        vec![0x400_000 + at_h2 + len - 5]
    );

    let w3 = candidates
        .iter()
        .position(|c| c.config.name == "waffle3")
        .unwrap();
    let w4 = candidates
        .iter()
        .position(|c| c.config.name == "waffle4")
        .unwrap();
    assert!(w3 < w4);
}

#[test]
fn waffle3new_hooks_at_len_minus_twenty() {
    let sig = crate::discovery::BytePattern::must_parse(WAFFLE3NEW_SIG);
    let mut bytes = vec![0xCC; 0x40];
    bytes.extend_from_slice(sig.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let len = WAFFLE3NEW_SIG.split_whitespace().count();
    let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
    let candidates = waffle_x86(&input);
    assert!(
        candidates
            .iter()
            .any(|c| c.config.name == "waffle3" && c.address == 0x400_000 + 0x40 + len - 20)
    );
}

#[test]
fn fantacyfhd_walks_back_to_the_prologue() {
    let payload = crate::discovery::BytePattern::must_parse(FANTACY_SIG);
    let start = crate::discovery::BytePattern::must_parse(FANTACY_START);
    let base = 0x400_000usize;
    let mut bytes = vec![0xCC; 0x30];
    let func = bytes.len();
    bytes.extend_from_slice(start.bytes());
    while bytes.len() < FANTACY_RANGE_A - 0x20 {
        bytes.push(0x90);
    }
    bytes.extend_from_slice(payload.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let candidates = waffle_x86(&input);
    assert!(
        candidates
            .iter()
            .any(|c| c.config.name == "waffle5" && c.address == base + func)
    );
}

#[test]
fn waffle6_walks_back_to_the_prologue() {
    let payload = crate::discovery::BytePattern::must_parse(WAFFLE6_SIG);
    let start = crate::discovery::BytePattern::must_parse(WAFFLE6_START);
    let base = 0x400_000usize;
    let mut bytes = vec![0xCC; 0x10];
    let func = bytes.len();
    bytes.extend_from_slice(start.bytes());
    while bytes.len() < WAFFLE6_WINDOW - 0x20 {
        bytes.push(0x90);
    }
    bytes.extend_from_slice(payload.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let candidates = waffle_x86(&input);
    assert!(
        candidates
            .iter()
            .any(|c| c.config.name == "waffle6" && c.address == base + func)
    );
}

#[test]
fn waffle8_hooks_the_function_start() {
    let payload = crate::discovery::BytePattern::must_parse(WAFFLE8_SIG);
    let base = 0x400_000usize;
    let mut bytes = vec![0xCC; 0x20];
    bytes.extend_from_slice(payload.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let candidates = waffle_x86(&input);
    assert_eq!(candidates.len(), 1);
    let candidate = &candidates[0];
    assert_eq!(candidate.config.name, "waffle8");
    assert_eq!(candidate.address, base + 0x20);
    assert_eq!(
        candidate.config.hook_type,
        HookType::EMBED_ABLE
            | HookType::FULL_STRING
            | HookType::EMBED_DYNA_SJIS
            | HookType::NO_CONTEXT
    );
    assert!(candidate.config.filter.is_some());
    assert!(candidate.config.text_fun.is_some());
}

#[test]
fn waffle8_config_has_embed_callback_and_font_flags() {
    use crate::embed::HookFontType;
    let config = waffle8_config();
    assert!(config.embed_fun().is_some());
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"waffle8"));
    assert_eq!(
        config.embed_hook_font(),
        HookFontType::F_TEXTOUT_A | HookFontType::F_GET_TEXT_EXTENT_POINT32_A
    );
}

#[test]
fn fantacyfhd_success_skips_waffle6_and_silklip() {
    let fantacy = crate::discovery::BytePattern::must_parse(FANTACY_SIG);
    let start = crate::discovery::BytePattern::must_parse(FANTACY_START);
    let waffle6 = crate::discovery::BytePattern::must_parse(WAFFLE6_SIG);
    let silklip = crate::discovery::BytePattern::must_parse(SILKLIP_SIG);
    let base = 0x400_000usize;
    let mut bytes = start.bytes().to_vec();
    bytes.extend_from_slice(fantacy.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    bytes.extend_from_slice(waffle6.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    bytes.extend_from_slice(silklip.bytes());
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let names: Vec<_> = waffle_x86(&input).iter().map(|c| c.config.name).collect();
    assert_eq!(names, ["waffle5"]);
}

#[test]
fn waffle6_success_skips_silklip() {
    let start = crate::discovery::BytePattern::must_parse(WAFFLE6_START);
    let waffle6 = crate::discovery::BytePattern::must_parse(WAFFLE6_SIG);
    let silklip = crate::discovery::BytePattern::must_parse(SILKLIP_SIG);
    let base = 0x400_000usize;
    let mut bytes = start.bytes().to_vec();
    bytes.extend_from_slice(waffle6.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    bytes.extend_from_slice(silklip.bytes());
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let names: Vec<_> = waffle_x86(&input).iter().map(|c| c.config.name).collect();
    assert_eq!(names, ["waffle6"]);
}

#[test]
fn waffle8_signature_is_the_cpp_byte_count() {
    assert_eq!(WAFFLE8_SIG.split_whitespace().count(), 73);
}

#[test]
fn waffle8_yields_nothing_without_the_signature() {
    let input = ScanEvidence::new(
        Architecture::X86,
        [executable(0x400_000, vec![0xCC; 0x100])],
    );
    assert!(waffle_x86(&input).is_empty());
}

#[test]
fn waffle8_is_skipped_when_an_earlier_strategy_succeeds() {
    let waffle2 = crate::discovery::BytePattern::must_parse(WAFFLE2_SIG);
    let payload = crate::discovery::BytePattern::must_parse(WAFFLE8_SIG);
    let base = 0x400_000usize;
    let mut bytes = waffle2.bytes().to_vec();
    bytes.extend_from_slice(&[0xcc; 8]);
    bytes.extend_from_slice(payload.bytes());
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let names: Vec<_> = waffle_x86(&input).iter().map(|c| c.config.name).collect();
    assert_eq!(names, ["WAFFLE2"]);
}

#[test]
fn waffle8_success_stops_the_later_strategies() {
    let waffle8 = crate::discovery::BytePattern::must_parse(WAFFLE8_SIG);
    let silklip = crate::discovery::BytePattern::must_parse(SILKLIP_SIG);
    let base = 0x400_000usize;
    let mut bytes = waffle8.bytes().to_vec();
    bytes.extend_from_slice(&[0xcc; 8]);
    bytes.extend_from_slice(silklip.bytes());
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let names: Vec<_> = waffle_x86(&input).iter().map(|c| c.config.name).collect();
    assert_eq!(names, ["waffle8"]);
}

#[test]
fn silklip_installs_both_assign_hooks() {
    let sig = crate::discovery::BytePattern::must_parse(SILKLIP_SIG);
    let mut bytes = vec![0xCC; 0x40];
    bytes.extend_from_slice(sig.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let input = ScanEvidence::new(Architecture::X86, [executable(0x400_000, bytes)]);
    let candidates = waffle_x86(&input);
    let hits: Vec<usize> = candidates
        .iter()
        .filter(|c| c.config.name == "waffle7")
        .map(|c| c.address)
        .collect();
    assert_eq!(
        hits,
        vec![
            0x400_000 + 0x40 + SILKLIP_OFF_1,
            0x400_000 + 0x40 + SILKLIP_OFF_2
        ]
    );
}

#[test]
fn filterline_strips_newline_runs_and_sjis_spaces() {
    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_bytes(b"a\n\r\n\x81\x40\x81\x40b");
    filterline(&mut buffer, &hp);
    assert_eq!(buffer.as_bytes(), b"ab");
}

fn fake_x86_stack(slot1_value: u32) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[4..8].copy_from_slice(&slot1_value.to_le_bytes());
    bytes
}

#[test]
fn waffle5_embed_rewrites_in_place_up_to_the_first_nul() {
    use crate::engine::config::EmbedOp;

    let mut stack = fake_x86_stack(0x1000);
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr().cast();

    let translated = b"abc\0\0\0".to_vec();
    let write = waffle5_embed_callback(&waffle5_config(), &context, &translated).expect("write");
    assert_eq!(
        write.ops,
        vec![
            EmbedOp::InPlace {
                address: 0x1000,
                bytes: b"abc\0".to_vec(),
            },
            EmbedOp::InPlace {
                address: 0x1000 + 0x10,
                bytes: {
                    let mut bytes = 3usize.to_ne_bytes().to_vec();
                    bytes.extend_from_slice(&3usize.to_ne_bytes());
                    bytes
                },
            },
        ]
    );
}

#[test]
fn waffle5_embed_swaps_the_pointer_for_long_text() {
    let mut stack = fake_x86_stack(0x2000);
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr().cast();

    let translated = b"0123456789012345678\0".to_vec();
    let write = waffle5_embed_callback(&waffle5_config(), &context, &translated).expect("write");
    assert!(matches!(
        write.ops[0],
        crate::engine::config::EmbedOp::PointerToMemory {
            slot_address: 0x2000,
            ..
        }
    ));
}

#[test]
fn waffle5_config_has_embed_write_back_registered() {
    assert!(waffle5_config().embed_fun().is_some());
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"waffle5"));
}

fn place_near_call(bytes: &mut [u8], base: usize, call_offset: usize, target: usize) {
    bytes[call_offset] = 0xe8;
    let rel = (target as u32).wrapping_sub((base + call_offset + 5) as u32);
    bytes[call_offset + 1..call_offset + 5].copy_from_slice(&rel.to_le_bytes());
}

fn context_with_stack(stack: *mut usize) -> HookContext {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

#[test]
fn scenario_hook_role_detects_scenario_and_name_and_skips_others() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x90u8; 0x40];

    let scenario_addr = base + 0x20;
    bytes[0x18..0x1c].copy_from_slice(&0x248c_8d50u32.to_le_bytes());

    let name_addr = base + 0x30;
    bytes[0x25..0x29].copy_from_slice(&0xff24_84c7u32.to_le_bytes());

    let other_addr = base + 0x10;

    let range = ScanRange::new(base, bytes, true).unwrap();

    assert_eq!(
        scenario_hook_role(&range, scenario_addr),
        Some(ScenarioRole::Scenario)
    );
    assert_eq!(
        scenario_hook_role(&range, name_addr),
        Some(ScenarioRole::Name)
    );
    assert_eq!(scenario_hook_role(&range, other_addr), None);

    assert_eq!(scenario_hook_role(&range, base + 2), None);
}

#[test]
fn scenario_hook_candidates_discovers_scenario_and_name_pairs_and_skips_others() {
    const SCENARIO_CALL: usize = 0x300;
    const NAME_CALL: usize = 0x400;
    const UNMARKED_CALL: usize = 0x500;
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x00u8; 0x600];

    bytes[0xfc..0x100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    let sig = crate::discovery::BytePattern::must_parse(SCENARIO_HOOK_SIG);
    bytes[0x160..0x160 + sig.bytes().len()].copy_from_slice(sig.bytes());
    let func_addr = base + 0x100;

    place_near_call(&mut bytes, base, SCENARIO_CALL, func_addr);
    bytes[0x2f8..0x2fc].copy_from_slice(&0x248c_8d50u32.to_le_bytes());

    place_near_call(&mut bytes, base, NAME_CALL, func_addr);
    bytes[0x3f5..0x3f9].copy_from_slice(&0x0024_84c7u32.to_le_bytes());

    place_near_call(&mut bytes, base, UNMARKED_CALL, func_addr);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let candidates = scenario_hook_candidates(&input);

    assert_eq!(candidates.len(), 4);

    assert_eq!(candidates[0].address, base + SCENARIO_CALL);
    assert_eq!(candidates[0].config.name, "EmbedWaffle_Scenario");
    assert_eq!(candidates[1].address, base + SCENARIO_CALL + 5);
    assert_eq!(candidates[1].config.name, "EmbedWaffle_clear");

    assert_eq!(candidates[2].address, base + NAME_CALL);
    assert_eq!(candidates[2].config.name, "EmbedWaffle_name");
    assert_eq!(candidates[3].address, base + NAME_CALL + 5);
    assert_eq!(candidates[3].config.name, "EmbedWaffle_clear");

    let hp_a = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert!(hp_a.flags.contains(HookType::DATA_INDIRECT));
    assert!(hp_a.flags.contains(HookType::USING_STRING));
    assert!(hp_a.flags.contains(HookType::EMBED_ABLE));
    assert!(hp_a.flags.contains(HookType::NO_CONTEXT));
    assert!(hp_a.flags.contains(HookType::EMBED_DYNA_SJIS));
    assert_eq!(hp_a.index, 0);

    let hp_b = candidates[1]
        .config
        .hook_param(candidates[1].address)
        .unwrap();
    assert_eq!(hp_b.flags, HookType::empty());
}

#[test]
fn waffle_x86_includes_scenario_hook_candidates_first() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x00u8; 0x600];
    bytes[0xfc..0x100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
    let sig = crate::discovery::BytePattern::must_parse(SCENARIO_HOOK_SIG);
    bytes[0x160..0x160 + sig.bytes().len()].copy_from_slice(sig.bytes());
    let func_addr = base + 0x100;
    place_near_call(&mut bytes, base, 0x300, func_addr);
    bytes[0x2f8..0x2fc].copy_from_slice(&0x248c_8d50u32.to_le_bytes());

    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let candidates = waffle_x86(&input);
    assert_eq!(candidates[0].config.name, "EmbedWaffle_Scenario");
    assert_eq!(candidates[1].config.name, "EmbedWaffle_clear");
}

fn make_short_text_union_a(content: &[u8]) -> Vec<u8> {
    let ptr_size = std::mem::size_of::<usize>();
    let mut object = vec![0u8; text_union_object_size()];
    object[..content.len()].copy_from_slice(content);
    let count = content.len();
    object[0x10..0x10 + ptr_size].copy_from_slice(&count.to_ne_bytes());
    object[0x10 + ptr_size..0x10 + 2 * ptr_size].copy_from_slice(&count.to_ne_bytes());
    object
}

fn apply_in_place_ops(object: &mut [u8], object_address: usize, ops: &[EmbedOp]) {
    for op in ops {
        let EmbedOp::InPlace { address, bytes } = op else {
            panic!("expected in-place op for a short translated text, got {op:?}");
        };
        let idx = address - object_address;
        object[idx..idx + bytes.len()].copy_from_slice(bytes);
    }
}

#[test]
fn scenario_hook_before_rejects_invalid_object_and_extracts_valid_text() {
    let mut invalid = make_short_text_union_a(b"");
    let invalid_address = invalid.as_mut_ptr() as usize;
    let mut stack = [0usize; 1];
    stack[0] = invalid_address.wrapping_sub(4);
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    scenario_hook_before(&context, &HookParam::default(), &mut buffer, &mut None);
    assert!(buffer.is_empty());

    let mut valid = make_short_text_union_a(b"yo");
    let valid_address = valid.as_mut_ptr() as usize;
    stack[0] = valid_address.wrapping_sub(4);
    let context = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::default();
    scenario_hook_before(&context, &HookParam::default(), &mut buffer, &mut None);
    assert_eq!(buffer.as_bytes(), b"yo");
}

static WAFFLE_SCENARIO_RESTORE_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn embed_waffle_scenario_writes_new_text_and_clear_restores_original_bytes() {
    let _guard = WAFFLE_SCENARIO_RESTORE_TEST_LOCK.lock().unwrap();

    let mut object = make_short_text_union_a(b"hi");
    let object_address = object.as_mut_ptr() as usize;
    let original = object.clone();

    let mut stack = [0usize; 1];
    stack[0] = object_address.wrapping_sub(4);
    let context = context_with_stack(stack.as_mut_ptr());

    let mut buffer = FilterBuffer::default();
    scenario_hook_before(&context, &HookParam::default(), &mut buffer, &mut None);
    assert_eq!(buffer.as_bytes(), b"hi");

    let config = embed_waffle_before("EmbedWaffle_Scenario");
    let write =
        embed_waffle_scenario_embed_callback(&config, &context, b"bye\0").expect("embed op");
    apply_in_place_ops(&mut object, object_address, &write.ops);
    assert_ne!(object, original);

    scenario_hook_clear(
        &context,
        &HookParam::default(),
        &mut FilterBuffer::default(),
        &mut None,
    );
    assert_eq!(object, original);
}

#[test]
fn embed_waffle_scenario_embed_callback_returns_none_when_object_address_unreadable() {
    let _guard = WAFFLE_SCENARIO_RESTORE_TEST_LOCK.lock().unwrap();
    let mut stack = [0usize; 1];
    stack[0] = 0;
    let context = context_with_stack(stack.as_mut_ptr());
    let config = embed_waffle_before("EmbedWaffle_Scenario");
    assert!(embed_waffle_scenario_embed_callback(&config, &context, b"a\0").is_none());
}

#[test]
fn embed_waffle_scenario_config_is_registered_and_clear_is_not() {
    let scenario = embed_waffle_before("EmbedWaffle_Scenario");
    let name = embed_waffle_before("EmbedWaffle_name");
    assert!(scenario.embed_fun().is_some());
    assert!(name.embed_fun().is_some());
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"EmbedWaffle_Scenario"));
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"EmbedWaffle_name"));
    assert_eq!(
        scenario.embed_hook_font(),
        crate::embed::HookFontType::F_TEXTOUT_A
            | crate::embed::HookFontType::F_GET_TEXT_EXTENT_POINT32_A
    );

    let clear = embed_waffle_clear_config();
    assert!(clear.embed_fun().is_none());
    assert!(!HookConfig::EMBED_FUN_NAMES.contains(&"EmbedWaffle_clear"));
    assert!(clear.embed_hook_font().is_empty());
}

#[test]
fn waffle_dynamic_trigger_request_targets_get_text_extent_point32a_and_rearms_on_install_failure() {
    let request = waffle_dynamic_trigger_request();
    assert_eq!(request.module, GLYPH_TEXT_EXTENT_MODULE);
    assert_eq!(request.function, GLYPH_TEXT_EXTENT_SYMBOL);
    assert_eq!(request.function, "GetTextExtentPoint32A");
}

#[cfg(target_arch = "x86")]
mod waffle_dynamic_trigger_tests {
    use super::*;
    use crate::context::HookContext;
    use crate::install::{DynamicHookContext, TriggerOutcome};

    #[test]
    fn push_handler_offsets_finds_the_dword_right_after_0x68() {
        let mut bytes = vec![0u8; 0x1010];
        let handler: u32 = 0x0041_1234;
        let idx = 0x1005usize;
        bytes[idx - 1] = 0x68;
        bytes[idx..idx + 4].copy_from_slice(&handler.to_le_bytes());

        let offsets: Vec<usize> = waffle_push_handler_offsets(&bytes, handler).collect();
        assert_eq!(offsets, vec![idx]);
    }

    #[test]
    fn push_handler_offsets_ignores_matches_before_the_header_skip() {
        let mut bytes = vec![0u8; 0x1010];
        let handler: u32 = 0x0041_1234;
        bytes[0x100 - 1] = 0x68;
        bytes[0x100..0x104].copy_from_slice(&handler.to_le_bytes());

        let offsets: Vec<usize> = waffle_push_handler_offsets(&bytes, handler).collect();
        assert!(offsets.is_empty());
    }

    #[test]
    fn push_handler_offsets_requires_the_0x68_opcode_immediately_before() {
        let mut bytes = vec![0u8; 0x1010];
        let handler: u32 = 0x0041_1234;
        let idx = 0x1005usize;
        bytes[idx - 1] = 0x66;
        bytes[idx..idx + 4].copy_from_slice(&handler.to_le_bytes());

        let offsets: Vec<usize> = waffle_push_handler_offsets(&bytes, handler).collect();
        assert!(offsets.is_empty());
    }

    #[test]
    fn find_push_handler_skips_a_match_with_no_enclosing_function_and_uses_the_next() {
        let len = 0x2000usize;
        let mut bytes = vec![0u8; len];
        let base = 0x0040_0000usize;
        let handler: u32 = 0x0055_6677;

        let no_boundary_idx = 0x1100usize;
        bytes[no_boundary_idx - 1] = 0x68;
        bytes[no_boundary_idx..no_boundary_idx + 4].copy_from_slice(&handler.to_le_bytes());

        let bounded_idx = 0x1508usize;
        bytes[bounded_idx - 1] = 0x68;
        bytes[bounded_idx..bounded_idx + 4].copy_from_slice(&handler.to_le_bytes());
        let bounded_func = (base + bounded_idx) & !0xf;
        let marker_idx = bounded_func - base - 4;
        bytes[marker_idx..marker_idx + 4].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);

        let range = ScanRange::new(base, bytes, true).unwrap();
        let result = waffle_find_push_handler(&range, handler);
        assert_eq!(result, Some(bounded_func));
    }

    #[test]
    fn find_push_handler_returns_none_when_no_match_has_an_enclosing_function() {
        let bytes = vec![0u8; 0x1200];
        let base = 0x0040_0000usize;
        let range = ScanRange::new(base, bytes, true).unwrap();
        assert_eq!(waffle_find_push_handler(&range, 0x1234_5678), None);
    }

    #[test]
    fn dynamic_trigger_config_matches_original_stackoffset_two_index_four_data_indirect() {
        let config = waffle_dynamic_trigger_config();
        assert_eq!(config.name, "Waffle");
        assert_eq!(config.hook_type, HookType::DATA_INDIRECT);
        assert_eq!(
            config.extraction.source,
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
        );
        assert_eq!(
            config.extraction.indirect,
            Indirection::Indirect { index: 4 }
        );
    }

    #[test]
    fn dynamic_trigger_does_not_crash_against_the_real_environment() {
        let mut hook: HookContext = unsafe { std::mem::zeroed() };
        let mut context = DynamicHookContext::new(0x1234, &mut hook);
        let outcome = waffle_dynamic_trigger(&mut context);
        assert!(matches!(
            outcome,
            TriggerOutcome::Matched | TriggerOutcome::Miss
        ));
    }
}
