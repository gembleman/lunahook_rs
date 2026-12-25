use super::*;

#[test]
fn register_offsets_match_x64_hook_context_layout() {
    assert_eq!(Register::R8.reg_offset(), -80);
    assert_eq!(Register::Rdx.reg_offset(), -40);
    assert_eq!(Register::Rcx.reg_offset(), -32);
    assert_eq!(Register::Rax.reg_offset(), -16);
}

#[test]
fn register_offsets_match_original_x86_hook_context_layout() {
    assert_eq!(Register::Eax.reg_offset(), -8);
    assert_eq!(Register::Ecx.reg_offset(), -12);
    assert_eq!(Register::Edx.reg_offset(), -16);
    assert_eq!(Register::Ebx.reg_offset(), -20);
    assert_eq!(Register::Esp.reg_offset(), -24);
    assert_eq!(Register::Ebp.reg_offset(), -28);
    assert_eq!(Register::Esi.reg_offset(), -32);
    assert_eq!(Register::Edi.reg_offset(), -36);
}

#[test]
fn x86_stack_slot_byte_offsets_are_four_byte_slots() {
    assert_eq!(
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))).hook_offset(),
        Some(16)
    );
    assert_eq!(
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))).stack_slot(),
        Some(StackSlot::X86(X86StackSlot(1)))
    );
}

#[test]
fn extraction_source_hook_offset_matches_stack_and_register() {
    assert_eq!(
        ExtractionSource::Stack(StackSlot::X64(X64StackSlot(26))).hook_offset(),
        Some(208)
    );
    assert_eq!(
        ExtractionSource::Register(Register::R8).hook_offset(),
        Some(-80)
    );
    assert_eq!(
        ExtractionSource::Stack(StackSlot::X64(X64StackSlot(26))).stack_slot(),
        Some(StackSlot::X64(X64StackSlot(26)))
    );
    assert_eq!(ExtractionSource::Register(Register::R8).stack_slot(), None);
}

#[test]
fn embed_minori_installs_get_glyph_outline_a() {
    let config = HookConfig::minori_embed();
    assert_eq!(
        config.embed_hook_font(),
        HookFontType::F_GET_GLYPH_OUTLINE_A
    );
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"EmbedMinori"));
}

#[test]
fn embed_bishop_installs_get_glyph_outline_w() {
    let config = HookConfig::bishop2_embed();
    assert_eq!(
        config.embed_hook_font(),
        HookFontType::F_GET_GLYPH_OUTLINE_W
    );
    assert!(config.embed_fun().is_some());
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"bishop"));
}

#[test]
fn bishop1_shares_name_but_is_not_embed_able() {
    let config = HookConfig::bishop1();
    assert!(!config.hook_type.contains(HookType::EMBED_ABLE));
    assert_eq!(config.embed_hook_font(), HookFontType::empty());
    assert!(config.embed_fun().is_none());
}

struct NoModules;

impl crate::hookcode::AddressToModule for NoModules {
    fn module_of(&self, _address: usize) -> Option<(String, usize)> {
        None
    }
}

#[test]
fn full_string_only_config_gets_using_string_and_matching_hookcode() {
    let config = HookConfig::codepink_sexfriend();
    assert!(!config.hook_type.contains(HookType::USING_STRING));
    let param = config.hook_param(0x1000).unwrap();
    assert!(
        param
            .flags
            .contains(HookType::FULL_STRING | HookType::USING_STRING)
    );
    let code = crate::hookcode::generate(&crate::params::RawHookParam::from(&param), &NoModules);
    assert!(code.starts_with("HS"), "{code}");
    assert!(code.contains('F'), "{code}");
}

#[test]
fn config_without_full_string_keeps_its_flags() {
    let mut config = HookConfig::codepink_sexfriend();
    config.hook_type = HookType::empty();
    let param = config.hook_param(0x1000).unwrap();
    assert_eq!(param.flags, HookType::empty());
}
