use super::*;

#[test]
fn print_sub_hooks_carry_the_embed_flag_set() {
    for config in [retouch1_config(), retouch2_config()] {
        assert!(config.hook_type.contains(HookType::USING_STRING));
        assert!(config.hook_type.contains(HookType::NO_CONTEXT));
        assert!(config.hook_type.contains(HookType::EMBED_ABLE));
        assert!(config.hook_type.contains(HookType::EMBED_AFTER_NEW));
        assert!(config.hook_type.contains(HookType::EMBED_DYNA_SJIS));
        let param = config.hook_param(0x1000_0000).unwrap();
        assert_eq!(param.embed_hook_font, RETOUCH_EMBED_HOOK_FONT);
        let raw = crate::params::RawHookParam::from(&param);
        assert_eq!(raw.embed_hook_font, RETOUCH_EMBED_HOOK_FONT.bits() as u64);
        assert_eq!(
            param.offset,
            StackSlot::X86(X86StackSlot(1)).byte_offset().unwrap() as i32
        );
    }
    assert_eq!(RETOUCH_EMBED_HOOK_FONT, HookFontType::F_GET_GLYPH_OUTLINE_A);
}

#[test]
fn old_pair_requires_both_fc_exports() {
    let both = retouch_attach(None, None, Some(0x2000), Some(0x3000));
    assert_eq!(both.len(), 2);
    assert_eq!(both[0].address, 0x2000);
    assert_eq!(both[0].config.name, "FCProjectAdvSystem::message");
    assert_eq!(both[1].address, 0x3000);
    assert_eq!(both[1].config.name, "FCProjectAdvSystem::name");
    assert_eq!(both[0].config.hook_type, HookType::USING_STRING);

    assert!(retouch_attach(None, None, Some(0x2000), None).is_empty());
    assert!(retouch_attach(None, None, None, Some(0x3000)).is_empty());
}

#[test]
fn discover_concatenates_all_available_halves() {
    let adapter = RetouchAdapter;
    let found = adapter.discover_exports(Some(0x1000), Some(0x2000), Some(0x3000), Some(0x4000));
    let all = found.candidates();

    assert_eq!(all.len(), 2);
    assert_eq!((all[0].address, all[0].config.name), (0x1000, "Retouch1"));
    assert_eq!((all[1].address, all[1].config.name), (0x2000, "Retouch2"));
    let none = adapter.discover_exports(None, None, None, None);
    assert_eq!(none, DiscoveryResult::NoMatch);
}

#[test]
fn special_hook_retouch1_splits_by_eax_ebx_and_reads_stack1() {
    let text = b"Pia\x00";
    let mut stack_space: [usize; 4] = [0; 4];
    stack_space[1] = text.as_ptr() as usize;
    let stack_ptr = stack_space.as_mut_ptr();

    #[cfg(target_arch = "x86")]
    let mk_ctx = |eax: usize, ebx: usize| HookContext {
        eflags: 0,
        edi: 0,
        esi: 0,
        ebp: 0,
        esp: 0,
        ebx,
        edx: 0,
        ecx: 0,
        eax,
        stack: stack_ptr,
        xmm: [crate::context::XmmRegister { lo: 0, hi: 0 }; 8],
    };
    #[cfg(target_arch = "x86_64")]
    let mk_ctx = |eax: usize, ebx: usize| HookContext {
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        r11: 0,
        r10: 0,
        r9: 0,
        r8: 0,
        rdi: 0,
        rsi: 0,
        rbp: 0,
        rsp: 0,
        rdx: 0,
        rcx: 0,
        rbx: ebx,
        rax: eax,
        eflags: 0,
        stack: stack_ptr,
        xmm: [crate::context::XmmRegister { lo: 0, hi: 0 }; 16],
    };
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let mk_ctx = |_eax: usize, _ebx: usize| HookContext {
        instruction_pointer: 0,
        stack: stack_ptr,
    };

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    special_hook_retouch1(
        &mk_ctx(0, 0x1234),
        &HookParam::default(),
        &mut buffer,
        &mut split,
    );
    assert_eq!(buffer.as_bytes(), b"Pia");
    assert_eq!(split, Some(FIXED_SPLIT_VALUE * 2));

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    special_hook_retouch1(
        &mk_ctx(0x5678, 0),
        &HookParam::default(),
        &mut buffer,
        &mut split,
    );
    assert_eq!(split, Some(FIXED_SPLIT_VALUE));

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    special_hook_retouch1(
        &mk_ctx(0x5678, 0x9abc),
        &HookParam::default(),
        &mut buffer,
        &mut split,
    );
    assert_eq!(split, Some(FIXED_SPLIT_VALUE * 3));

    unsafe { *stack_ptr.add(1) = 0 };
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    special_hook_retouch1(
        &mk_ctx(0, 0),
        &HookParam::default(),
        &mut buffer,
        &mut split,
    );
    assert!(buffer.is_empty());
}

#[test]
fn history_hook_follows_the_e8_rel32_target() {
    let pattern = BytePattern::parse(HISTORY_SIG).unwrap();
    let base = 0x500_000;
    let call = base + pattern.len() - 1;
    let target = base + 0x180;
    let rel = (target as u32).wrapping_sub((call + 5) as u32) as i32;
    let mut bytes = vec![0xcc; pattern.len() + 8];
    bytes[..pattern.len()].copy_from_slice(pattern.bytes());
    bytes[pattern.len()..pattern.len() + 4].copy_from_slice(&rel.to_le_bytes());
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module(RESIDENT_MODULE);
    let input = crate::engine::ScanEvidence::new(Architecture::X86, [range]);
    let candidates = history_candidates(&input);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, target);
    assert_eq!(candidates[0].config.name, "RetouchHistory");
    let param = candidates[0].config.hook_param(target).unwrap();
    assert_eq!(param.embed_hook_font, RETOUCH_EMBED_HOOK_FONT);
    assert_eq!(
        crate::params::RawHookParam::from(&param).embed_hook_font,
        RETOUCH_EMBED_HOOK_FONT.bits() as u64
    );
}

#[test]
fn history_hook_joins_adjacent_resident_ranges() {
    let pattern = BytePattern::parse(HISTORY_SIG).unwrap();
    let base = 0x600_000;
    let call = base + pattern.len() - 1;
    let target = base + 0x240;
    let rel = (target as u32).wrapping_sub((call + 5) as u32) as i32;
    let mut bytes = vec![0xcc; pattern.len() + 8];
    bytes[..pattern.len()].copy_from_slice(pattern.bytes());
    bytes[pattern.len()..pattern.len() + 4].copy_from_slice(&rel.to_le_bytes());
    let split = pattern.len() - 2;
    let left = ScanRange::new(base, bytes[..split].to_vec(), true)
        .unwrap()
        .with_module(RESIDENT_MODULE);
    let right = ScanRange::new(base + split, bytes[split..].to_vec(), true)
        .unwrap()
        .with_module(RESIDENT_MODULE);
    let input = crate::engine::ScanEvidence::new(Architecture::X86, [left, right]);
    let candidates = history_candidates(&input);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, target);
}

#[test]
fn history_success_short_circuits_old_pair() {
    let pattern = BytePattern::parse(HISTORY_SIG).unwrap();
    let base = 0x700_000;
    let mut bytes = vec![0xcc; pattern.len() + 8];
    bytes[..pattern.len()].copy_from_slice(pattern.bytes());
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module(RESIDENT_MODULE);
    let input = crate::engine::ScanEvidence::new(Architecture::X86, [range]);
    let candidates = retouch_attach_with_scan(&input, None, None, Some(0x8000), Some(0x9000));
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "RetouchHistory");
}
