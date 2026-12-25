use super::*;
use std::collections::HashSet;

fn decode_module(raw: &[u16; 120]) -> String {
    let len = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    String::from_utf16(&raw[..len]).unwrap()
}

fn decode_function(raw: &[u8; 120]) -> String {
    let len = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    String::from_utf8(raw[..len].to_vec()).unwrap()
}

#[cfg(target_pointer_width = "32")]
#[test]
fn getarg_matches_stack_offsets_on_x86() {
    assert_eq!(ARG_SZ, 4);
    assert_eq!(getarg(0), 0);
    assert_eq!(getarg(1), 4);
    assert_eq!(getarg(2), 8);
    assert_eq!(getarg(3), 12);
    assert_eq!(getarg(4), 16);
    assert_eq!(getarg(5), 20);
    assert_eq!(getarg(6), 24);
    assert_eq!(getarg(7), 28);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn getarg_matches_register_and_stack_offsets_on_x64() {
    assert_eq!(ARG_SZ, 8);
    assert_eq!(getarg(0), 0);
    assert_eq!(getarg(1), -32);
    assert_eq!(getarg(2), -40);
    assert_eq!(getarg(3), -80);
    assert_eq!(getarg(4), -88);
    assert_eq!(getarg(5), 40);
    assert_eq!(getarg(6), 48);
    assert_eq!(getarg(7), 56);
}

#[test]
fn ext_text_out_a_offsets() {
    let def = GDI_HOOKS
        .iter()
        .find(|d| d.function == "ExtTextOutA")
        .unwrap();
    let raw = def.to_raw_hook_param();
    assert_eq!(decode_module(&raw.module), "gdi32.dll");
    assert_eq!(decode_function(&raw.function), "ExtTextOutA");
    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(raw.offset, 24);
        assert_eq!(raw.split, 4);
        assert_eq!(raw.length_offset, 7);
    }
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(raw.offset, 48);
        assert_eq!(raw.split, -32);
        assert_eq!(raw.length_offset, 7);
    }
    assert_eq!(raw.index, 0);
    assert_eq!(raw.split_index, 0);
    let flags = HookType::from_bits_retain(raw.hook_type);
    assert!(flags.contains(HookType::USING_STRING));
    assert!(flags.contains(HookType::MODULE_OFFSET));
    assert!(flags.contains(HookType::FUNCTION_OFFSET));
    assert!(!flags.contains(HookType::USING_SPLIT));
}

#[test]
fn gdip_draw_driver_string_offsets_negative_length_offset_on_x64() {
    let def = GDI_PLUS_HOOKS
        .iter()
        .find(|d| d.function == "GdipDrawDriverString")
        .unwrap();
    let raw = def.to_raw_hook_param();
    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(raw.offset, 4);
        assert_eq!(raw.split, 12);
        assert_eq!(raw.length_offset, 2);
    }
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(raw.offset, -32);
        assert_eq!(raw.split, -80);

        assert_eq!(raw.length_offset, -5);
    }
}

#[test]
fn sys_alloc_string_len_offsets() {
    let def = OTHER_HOOKS
        .iter()
        .find(|d| d.function == "SysAllocStringLen")
        .unwrap();
    let raw = def.to_raw_hook_param();
    assert_eq!(decode_module(&raw.module), "OLEAUT32.dll");
    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(raw.offset, 4);
        assert_eq!(raw.split, 0);
        assert_eq!(raw.length_offset, 2);
    }
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(raw.offset, -32);
        assert_eq!(raw.split, 0);
        assert_eq!(raw.length_offset, -5);
    }
    let flags = HookType::from_bits_retain(raw.hook_type);
    assert!(flags.contains(HookType::KNOWN_UNSTABLE));
    assert!(flags.contains(HookType::CODEC_UTF16));
}

#[test]
fn d3dx_create_text_offsets() {
    let a = D3DX_HOOKS
        .iter()
        .find(|d| d.function == "D3DXCreateTextA")
        .unwrap();
    let w = D3DX_HOOKS
        .iter()
        .find(|d| d.function == "D3DXCreateTextW")
        .unwrap();
    let raw_a = a.to_raw_hook_param("d3dx9_43.dll");
    let raw_w = w.to_raw_hook_param("d3dx9_43.dll");
    assert_eq!(decode_module(&raw_a.module), "d3dx9_43.dll");
    assert_eq!(decode_module(&raw_w.module), "d3dx9_43.dll");
    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(raw_a.offset, 12);
        assert_eq!(raw_w.offset, 12);
    }
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(raw_a.offset, -80);
        assert_eq!(raw_w.offset, -80);
    }
    assert_eq!(raw_a.split, 0);
    assert_eq!(raw_a.length_offset, 0);
    let flags_a = HookType::from_bits_retain(raw_a.hook_type);
    let flags_w = HookType::from_bits_retain(raw_w.hook_type);
    assert!(!flags_a.contains(HookType::CODEC_UTF16));
    assert!(flags_w.contains(HookType::CODEC_UTF16));
}

#[test]
fn id3dx_font_vtable_pair_transcribes_slots_flags_and_offsets() {
    assert_eq!(
        D3DX_FONT_VTABLE_HOOKS
            .iter()
            .map(|d| (d.name, d.vtable_slot))
            .collect::<Vec<_>>(),
        vec![("ID3DXFont::DrawTextA", 14), ("ID3DXFont::DrawTextW", 15),]
    );
    let a = D3DX_FONT_VTABLE_HOOKS[0].to_raw_hook_param();
    let wt = D3DX_FONT_VTABLE_HOOKS[1].to_raw_hook_param();

    assert_eq!(a.module, [0u16; 120]);
    assert_eq!(a.function, [0u8; 120]);

    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(a.offset, 12);
        assert_eq!(wt.offset, 12);
    }
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(a.offset, 24);
        assert_eq!(wt.offset, 24);
        assert_ne!(a.offset, getarg(3));
    }

    assert_eq!(a.length_offset, 4);
    assert_eq!(wt.length_offset, 4);
    assert_eq!(a.split, 0);
    assert_eq!(wt.split, 0);

    let flags_a = HookType::from_bits_retain(a.hook_type);
    let flags_w = HookType::from_bits_retain(wt.hook_type);
    assert_eq!(flags_a, HookType::USING_STRING);
    assert_eq!(flags_w, HookType::USING_STRING | HookType::CODEC_UTF16);
}

#[test]
fn char_prev_ex_a_bug_is_preserved() {
    let def = OTHER_HOOKS
        .iter()
        .find(|d| d.function == "CharPrevExA")
        .unwrap();
    let raw = def.to_raw_hook_param();
    let flags = HookType::from_bits_retain(raw.hook_type);
    assert!(flags.contains(HookType::CODEC_UTF16));
    assert!(flags.contains(HookType::DATA_INDIRECT));
}

#[test]
fn every_hook_def_materializes_with_module_offset_and_function_offset_but_never_using_split() {
    for def in GDI_HOOKS
        .iter()
        .chain(GDI_PLUS_HOOKS.iter())
        .chain(OTHER_HOOKS.iter())
    {
        let raw = def.to_raw_hook_param();
        assert_eq!(
            decode_module(&raw.module),
            def.module,
            "module for {}",
            def.function
        );
        assert_eq!(decode_function(&raw.function), def.function);
        let flags = HookType::from_bits_retain(raw.hook_type);
        assert!(flags.contains(HookType::MODULE_OFFSET), "{}", def.function);
        assert!(
            flags.contains(HookType::FUNCTION_OFFSET),
            "{}",
            def.function
        );
        assert!(!flags.contains(HookType::USING_SPLIT), "{}", def.function);
    }
    for def in D3DX_HOOKS.iter() {
        let raw = def.to_raw_hook_param("d3dx10_43.dll");
        assert_eq!(decode_module(&raw.module), "d3dx10_43.dll");
        assert_eq!(decode_function(&raw.function), def.function);
        let flags = HookType::from_bits_retain(raw.hook_type);
        assert!(flags.contains(HookType::MODULE_OFFSET));
        assert!(flags.contains(HookType::FUNCTION_OFFSET));
        assert!(!flags.contains(HookType::USING_SPLIT));
    }
}

#[test]
fn pc_hook_group_fixed_defs_cover_gdi_and_gdi_plus_but_not_d3dx() {
    let defs = PcHookGroup::GdiGdiPlusD3dx.fixed_hook_defs();
    assert_eq!(defs.len(), GDI_HOOKS.len() + GDI_PLUS_HOOKS.len());
    let names: HashSet<&str> = defs.iter().map(|d| d.function).collect();
    assert!(names.contains("GetTextExtentPoint32A"));
    assert!(names.contains("GdipDrawString"));
    assert!(!names.contains("D3DXCreateTextA"));

    let other_defs = PcHookGroup::Other.fixed_hook_defs();
    assert_eq!(other_defs.len(), OTHER_HOOKS.len());
}

#[test]
fn pc_hook_group_request_constructors_carry_the_filter() {
    let whole = PcHookGroupRequest::group(PcHookGroup::Other);
    assert_eq!(whole.group, PcHookGroup::Other);
    assert_eq!(whole.only_function, None);

    let filtered = PcHookGroupRequest::function(PcHookGroup::GdiGdiPlusD3dx, "GetGlyphOutlineW");
    assert_eq!(filtered.group, PcHookGroup::GdiGdiPlusD3dx);
    assert_eq!(filtered.only_function, Some("GetGlyphOutlineW"));
}

#[test]
fn encode_module_and_function_truncate_and_nul_terminate() {
    let long_module = "a".repeat(200);
    let encoded = encode_module(&long_module);
    assert_eq!(encoded.len(), 120);
    assert_eq!(encoded[119], 0);
    assert_eq!(encoded[118], 'a' as u16);

    let long_function = "b".repeat(200);
    let encoded_fn = encode_function(&long_function);
    assert_eq!(encoded_fn.len(), 120);
    assert_eq!(encoded_fn[119], 0);
    assert_eq!(encoded_fn[118], b'b');
}
