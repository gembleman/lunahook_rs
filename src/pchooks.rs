use crate::params::{HookType, RawHookParam};

#[cfg(target_pointer_width = "32")]
pub const ARG_SZ: i32 = 4;

#[cfg(target_pointer_width = "64")]
pub const ARG_SZ: i32 = 8;

pub(crate) fn getarg(idx: i32) -> i32 {
    #[cfg(target_pointer_width = "64")]
    {
        match idx {
            1 => -32,
            2 => -40,
            3 => -80,
            4 => -88,
            _ => idx * ARG_SZ,
        }
    }
    #[cfg(target_pointer_width = "32")]
    {
        idx * ARG_SZ
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HookDef {
    pub module: &'static str,

    pub function: &'static str,
    data: i32,
    split_off: i32,
    flags: HookType,
    len_off: i32,
}

impl HookDef {
    const fn new(
        module: &'static str,
        function: &'static str,
        data: i32,
        split_off: i32,
        flags: HookType,
        len_off: i32,
    ) -> Self {
        Self {
            module,
            function,
            data,
            split_off,
            flags,
            len_off,
        }
    }

    pub fn to_raw_hook_param(&self) -> RawHookParam {
        build_raw_hook_param(
            self.module,
            self.function,
            self.data,
            self.split_off,
            self.flags,
            self.len_off,
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub struct D3dxHookDef {
    pub function: &'static str,
    data: i32,
    split_off: i32,
    flags: HookType,
    len_off: i32,
}

impl D3dxHookDef {
    const fn new(
        function: &'static str,
        data: i32,
        split_off: i32,
        flags: HookType,
        len_off: i32,
    ) -> Self {
        Self {
            function,
            data,
            split_off,
            flags,
            len_off,
        }
    }

    pub fn to_raw_hook_param(&self, module: &str) -> RawHookParam {
        build_raw_hook_param(
            module,
            self.function,
            self.data,
            self.split_off,
            self.flags,
            self.len_off,
        )
    }
}

fn stack_offset(idx: i32) -> i32 {
    idx * ARG_SZ
}

#[derive(Clone, Copy, Debug)]
pub struct D3dxFontVtableDef {
    pub name: &'static str,

    pub vtable_slot: usize,
    offset_stack_index: i32,
    length_offset: i16,
    flags: HookType,
}

impl D3dxFontVtableDef {
    const fn new(
        name: &'static str,
        vtable_slot: usize,
        offset_stack_index: i32,
        length_offset: i16,
        flags: HookType,
    ) -> Self {
        Self {
            name,
            vtable_slot,
            offset_stack_index,
            length_offset,
            flags,
        }
    }

    pub fn to_raw_hook_param(&self) -> RawHookParam {
        RawHookParam {
            module: encode_module(""),
            function: encode_function(""),
            offset: stack_offset(self.offset_stack_index),
            index: 0,
            split: 0,
            split_index: 0,
            hook_type: self.flags.bits(),
            length_offset: self.length_offset,
            ..RawHookParam::default()
        }
    }
}

fn build_raw_hook_param(
    module: &str,
    function: &str,
    data: i32,
    split_off: i32,
    flags: HookType,
    len_off: i32,
) -> RawHookParam {
    let hook_type = flags
        .union(HookType::MODULE_OFFSET)
        .union(HookType::FUNCTION_OFFSET)
        .bits();

    RawHookParam {
        module: encode_module(module),
        function: encode_function(function),
        offset: getarg(data),
        index: getarg(0),
        split: getarg(split_off),
        split_index: getarg(0),
        hook_type,
        length_offset: (getarg(len_off) / ARG_SZ) as i16,
        ..RawHookParam::default()
    }
}

fn encode_module(s: &str) -> [u16; 120] {
    let mut out = [0u16; 120];
    for (i, unit) in s.encode_utf16().enumerate() {
        if i >= out.len() - 1 {
            break;
        }
        out[i] = unit;
    }
    out
}

fn encode_function(s: &str) -> [u8; 120] {
    let mut out = [0u8; 120];
    let bytes = s.as_bytes();
    let n = bytes.len().min(out.len() - 1);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PcHookGroup {
    GdiGdiPlusD3dx,

    Other,
}

impl PcHookGroup {
    pub const fn wire_value(self) -> i32 {
        match self {
            Self::GdiGdiPlusD3dx => 0,
            Self::Other => 1,
        }
    }

    pub const fn from_wire_value(which: i32) -> Option<Self> {
        match which {
            0 => Some(Self::GdiGdiPlusD3dx),
            1 => Some(Self::Other),
            _ => None,
        }
    }

    pub fn fixed_hook_defs(self) -> Vec<&'static HookDef> {
        match self {
            Self::GdiGdiPlusD3dx => GDI_HOOKS.iter().chain(GDI_PLUS_HOOKS.iter()).collect(),
            Self::Other => OTHER_HOOKS.iter().collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PcHookGroupRequest {
    pub group: PcHookGroup,

    pub only_function: Option<&'static str>,
}

impl PcHookGroupRequest {
    pub const fn group(group: PcHookGroup) -> Self {
        Self {
            group,
            only_function: None,
        }
    }

    pub const fn function(group: PcHookGroup, function: &'static str) -> Self {
        Self {
            group,
            only_function: Some(function),
        }
    }
}

use HookType as T;

pub static GDI_HOOKS: &[HookDef] = &[
    HookDef::new(
        "gdi32.dll",
        "GetTextExtentPoint32A",
        2,
        1,
        T::USING_STRING,
        3,
    ),
    HookDef::new(
        "gdi32.dll",
        "GetTextExtentExPointA",
        2,
        1,
        T::USING_STRING,
        3,
    ),
    HookDef::new(
        "gdi32.dll",
        "GetCharacterPlacementA",
        2,
        1,
        T::USING_STRING,
        3,
    ),
    HookDef::new("gdi32.dll", "GetGlyphIndicesA", 2, 1, T::USING_STRING, 3),
    HookDef::new("gdi32.dll", "GetGlyphOutlineA", 2, 1, T::CODEC_ANSI_BE, 0),
    HookDef::new("gdi32.dll", "ExtTextOutA", 6, 1, T::USING_STRING, 7),
    HookDef::new("gdi32.dll", "TextOutA", 4, 1, T::USING_STRING, 5),
    HookDef::new("gdi32.dll", "GetCharABCWidthsA", 2, 1, T::CODEC_ANSI_BE, 0),
    HookDef::new(
        "gdi32.dll",
        "GetCharABCWidthsFloatA",
        2,
        1,
        T::CODEC_ANSI_BE,
        0,
    ),
    HookDef::new("gdi32.dll", "GetCharWidth32A", 2, 1, T::CODEC_ANSI_BE, 0),
    HookDef::new("gdi32.dll", "GetCharWidthFloatA", 2, 1, T::CODEC_ANSI_BE, 0),
    HookDef::new(
        "gdi32.dll",
        "GetTextExtentPoint32W",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "gdi32.dll",
        "GetTextExtentExPointW",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "gdi32.dll",
        "GetCharacterPlacementW",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "gdi32.dll",
        "GetGlyphIndicesW",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new("gdi32.dll", "GetGlyphOutlineW", 2, 1, T::CODEC_UTF16, 0),
    HookDef::new(
        "gdi32.dll",
        "TextOutW",
        4,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        5,
    ),
    HookDef::new("gdi32.dll", "GetCharABCWidthsW", 2, 1, T::CODEC_UTF16, 0),
    HookDef::new(
        "gdi32.dll",
        "GetCharABCWidthsFloatW",
        2,
        1,
        T::CODEC_UTF16,
        0,
    ),
    HookDef::new("gdi32.dll", "GetCharWidth32W", 2, 1, T::CODEC_UTF16, 0),
    HookDef::new("gdi32.dll", "GetCharWidthFloatW", 2, 1, T::CODEC_UTF16, 0),
    HookDef::new("user32.dll", "DrawTextA", 2, 1, T::USING_STRING, 3),
    HookDef::new("user32.dll", "DrawTextExA", 2, 1, T::USING_STRING, 3),
    HookDef::new("user32.dll", "TabbedTextOutA", 4, 1, T::USING_STRING, 5),
    HookDef::new(
        "user32.dll",
        "GetTabbedTextExtentA",
        2,
        1,
        T::USING_STRING,
        3,
    ),
    HookDef::new(
        "user32.dll",
        "DrawTextW",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "user32.dll",
        "DrawTextExW",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "user32.dll",
        "TabbedTextOutW",
        4,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        5,
    ),
    HookDef::new(
        "user32.dll",
        "GetTabbedTextExtentW",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
];

pub static GDI_PLUS_HOOKS: &[HookDef] = &[
    HookDef::new(
        "gdiplus.dll",
        "GdipAddPathString",
        2,
        5,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "gdiplus.dll",
        "GdipAddPathStringI",
        2,
        5,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "gdiplus.dll",
        "GdipMeasureCharacterRanges",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "gdiplus.dll",
        "GdipDrawString",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "gdiplus.dll",
        "GdipMeasureString",
        2,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "gdiplus.dll",
        "GdipDrawDriverString",
        1,
        3,
        T::CODEC_UTF16.union(T::USING_STRING),
        2,
    ),
    HookDef::new(
        "gdiplus.dll",
        "GdipMeasureDriverString",
        1,
        3,
        T::CODEC_UTF16.union(T::USING_STRING),
        2,
    ),
];

pub static D3DX_HOOKS: &[D3dxHookDef] = &[
    D3dxHookDef::new("D3DXCreateTextA", 3, 0, T::USING_STRING, 0),
    D3dxHookDef::new(
        "D3DXCreateTextW",
        3,
        0,
        T::USING_STRING.union(T::CODEC_UTF16),
        0,
    ),
];

pub static D3DX_FONT_VTABLE_HOOKS: &[D3dxFontVtableDef] = &[
    D3dxFontVtableDef::new("ID3DXFont::DrawTextA", 14, 3, 4, T::USING_STRING),
    D3dxFontVtableDef::new(
        "ID3DXFont::DrawTextW",
        15,
        3,
        4,
        T::USING_STRING.union(T::CODEC_UTF16),
    ),
];

pub static OTHER_HOOKS: &[HookDef] = &[
    HookDef::new("kernel32.dll", "lstrlenA", 1, 1, T::USING_STRING, 0),
    HookDef::new("kernel32.dll", "lstrcpyA", 2, 0, T::USING_STRING, 0),
    HookDef::new("kernel32.dll", "lstrcpynA", 2, 0, T::USING_STRING, 0),
    HookDef::new(
        "kernel32.dll",
        "lstrlenW",
        1,
        1,
        T::CODEC_UTF16.union(T::USING_STRING),
        0,
    ),
    HookDef::new(
        "kernel32.dll",
        "lstrcpyW",
        2,
        0,
        T::CODEC_UTF16.union(T::USING_STRING),
        0,
    ),
    HookDef::new(
        "kernel32.dll",
        "lstrcpynW",
        2,
        0,
        T::CODEC_UTF16.union(T::USING_STRING),
        0,
    ),
    HookDef::new(
        "kernel32.dll",
        "MultiByteToWideChar",
        3,
        4,
        T::USING_STRING,
        4,
    ),
    HookDef::new(
        "kernel32.dll",
        "WideCharToMultiByte",
        3,
        4,
        T::CODEC_UTF16.union(T::USING_STRING),
        4,
    ),
    HookDef::new("kernel32.dll", "GetStringTypeA", 3, 0, T::USING_STRING, 4),
    HookDef::new("kernel32.dll", "GetStringTypeExA", 3, 0, T::USING_STRING, 4),
    HookDef::new("kernel32.dll", "FoldStringA", 2, 0, T::USING_STRING, 3),
    HookDef::new(
        "kernel32.dll",
        "GetStringTypeW",
        2,
        0,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new(
        "kernel32.dll",
        "GetStringTypeExW",
        3,
        0,
        T::CODEC_UTF16.union(T::USING_STRING),
        4,
    ),
    HookDef::new(
        "kernel32.dll",
        "FoldStringW",
        2,
        0,
        T::CODEC_UTF16.union(T::USING_STRING),
        3,
    ),
    HookDef::new("user32.dll", "CharNextA", 1, 0, T::DATA_INDIRECT, 0),
    HookDef::new(
        "user32.dll",
        "CharNextW",
        1,
        0,
        T::CODEC_UTF16.union(T::DATA_INDIRECT),
        0,
    ),
    HookDef::new("user32.dll", "CharPrevA", 1, 0, T::DATA_INDIRECT, 0),
    HookDef::new(
        "user32.dll",
        "CharPrevW",
        1,
        0,
        T::CODEC_UTF16.union(T::DATA_INDIRECT),
        0,
    ),
    HookDef::new("user32.dll", "CharNextExA", 2, 0, T::DATA_INDIRECT, 0),
    HookDef::new(
        "user32.dll",
        "CharPrevExA",
        2,
        0,
        T::CODEC_UTF16.union(T::DATA_INDIRECT),
        0,
    ),
    HookDef::new("user32.dll", "wvsprintfA", 2, 0, T::USING_STRING, 0),
    HookDef::new(
        "user32.dll",
        "wvsprintfW",
        2,
        0,
        T::CODEC_UTF16.union(T::USING_STRING),
        0,
    ),
    HookDef::new(
        "OLEAUT32.dll",
        "SysAllocString",
        1,
        0,
        T::CODEC_UTF16.union(T::USING_STRING),
        0,
    ),
    HookDef::new(
        "OLEAUT32.dll",
        "SysAllocStringLen",
        1,
        0,
        T::CODEC_UTF16
            .union(T::USING_STRING)
            .union(T::KNOWN_UNSTABLE),
        2,
    ),
];

#[cfg(test)]
#[path = "../tests/unit/pchooks.rs"]
mod tests;
