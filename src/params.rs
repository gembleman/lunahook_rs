use bitflags::bitflags;

use crate::embed::HookFontType;

bitflags! {

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
    pub struct HookType: u64 {
        const CODEC_ANSI_LE = 0;
        const CODEC_ANSI_BE = 1 << 0;
        const CODEC_UTF8 = 1 << 1;
        const CODEC_UTF16 = 1 << 2;
        const CODEC_UTF32 = 1 << 3;
        const USING_CHAR = 1 << 4;
        const USING_STRING = 1 << 5;
        const CSHARP_STRING = 1 << 6;
        const FULL_STRING = 1 << 7;
        const DATA_INDIRECT = 1 << 8;
        const USING_SPLIT = 1 << 9;
        const SPLIT_INDIRECT = 1 << 10;
        const FIXING_SPLIT = 1 << 11;
        const NO_CONTEXT = 1 << 12;
        const MODULE_OFFSET = 1 << 13;
        const FUNCTION_OFFSET = 1 << 14;
        const KNOWN_UNSTABLE = 1 << 15;
        const EMBED_ABLE = 1 << 16;
        const EMBED_DYNA_SJIS = 1 << 17;
        const EMBED_AFTER_NEW = 1 << 18;
        const EMBED_AFTER_OVERWRITE = 1 << 19;
        const EMBED_INSERT_SPACE_ALWAYS = 1 << 20;
        const EMBED_INSERT_SPACE_AFTER_UNENCODABLE = 1 << 21;
        const BREAK_POINT = 1 << 22;
        const DIRECT_READ = 1 << 23;
        const HOOK_RETURN = 1 << 24;
        const HOOK_EMPTY = 1 << 25;


        const USING_UNICODE = Self::USING_STRING.bits();
        const CODEC_SHIFT_JIS = Self::CODEC_ANSI_LE.bits();
        const SPLIT = Self::SPLIT_INDIRECT.bits();
        const BIG_ENDIAN = Self::CODEC_ANSI_BE.bits();
        const USING_LENGTH = Self::FULL_STRING.bits();
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JitType {
    #[default]
    PC = 0,
    YUZU = 1,
    PPSSPP = 2,
    VITA3K = 3,
    RPCS3 = 4,
    UNITY = 5,
    PCSX2 = 6,
}

pub type FilterFun = fn(buffer: &mut crate::filters::FilterBuffer, hp: &HookParam);

pub type TextFun = fn(
    context: &crate::context::HookContext,
    hp: &HookParam,
    buffer: &mut crate::filters::FilterBuffer,
    split: &mut Option<usize>,
);

#[repr(C)]
#[allow(unpredictable_function_pointer_comparisons)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HookParam {
    pub address: usize,
    pub offset: i32,
    pub index: i32,
    pub split: i32,
    pub split_index: i32,
    pub flags: HookType,
    pub codepage: u32,
    pub length_offset: i16,

    pub padding: u64,
    pub user_value: usize,

    pub filter_fun: Option<FilterFun>,

    pub text_fun: Option<TextFun>,

    pub line_separator_units: &'static [u16],

    pub embed_hook_font: HookFontType,

    pub name: [u8; 64],
}

impl Default for HookParam {
    fn default() -> Self {
        Self {
            address: 0,
            offset: 0,
            index: 0,
            split: 0,
            split_index: 0,
            flags: HookType::empty(),
            codepage: 0,
            length_offset: 0,
            padding: 0,
            user_value: 0,
            filter_fun: None,
            text_fun: None,
            line_separator_units: &[],
            embed_hook_font: HookFontType::empty(),
            name: [0; 64],
        }
    }
}

impl HookParam {
    pub const fn new(address: usize) -> Self {
        Self {
            address,
            ..Self::const_default()
        }
    }
    const fn const_default() -> Self {
        Self {
            address: 0,
            offset: 0,
            index: 0,
            split: 0,
            split_index: 0,
            flags: HookType::empty(),
            codepage: 0,
            length_offset: 0,
            padding: 0,
            user_value: 0,
            filter_fun: None,
            text_fun: None,
            line_separator_units: &[],
            embed_hook_font: HookFontType::empty(),
            name: [0; 64],
        }
    }
    pub fn is_ascii(&self) -> bool {
        !self
            .flags
            .intersects(HookType::CODEC_UTF8 | HookType::CODEC_UTF16 | HookType::CODEC_UTF32)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawHookParam {
    pub address: u64,
    pub offset: i32,
    pub index: i32,
    pub split: i32,
    pub split_index: i32,
    pub module: [u16; 120],
    pub function: [u8; 120],
    pub hook_type: u64,
    pub codepage: u32,
    pub length_offset: i16,
    pub padding: u64,
    pub user_value: u64,
    pub text_fun: u64,
    pub filter_fun: u64,
    pub embed_fun: u64,
    pub embed_hook_font: u64,
    pub line_separator: u64,
    pub name: [u8; 60],
    pub hookcode: [u16; 500],
    pub detected_codepage: u32,
    pub emu_addr: u32,
    pub jittype: JitType,
}

impl Default for RawHookParam {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

impl From<&HookParam> for RawHookParam {
    fn from(param: &HookParam) -> Self {
        let mut raw = RawHookParam::new(param.address as u64);
        raw.offset = param.offset;
        raw.index = param.index;
        raw.split = param.split;
        raw.split_index = param.split_index;
        raw.hook_type = param.flags.bits();
        raw.codepage = param.codepage;
        raw.length_offset = param.length_offset;
        raw.padding = param.padding;
        raw.user_value = param.user_value as u64;
        raw.filter_fun = param.filter_fun.map_or(0, |fun| fun as usize as u64);
        raw.text_fun = param.text_fun.map_or(0, |fun| fun as usize as u64);
        raw.embed_hook_font = param.embed_hook_font.bits() as u64;
        let take = param.name.len().min(raw.name.len());
        raw.name[..take].copy_from_slice(&param.name[..take]);
        raw
    }
}

impl RawHookParam {
    pub const fn new(address: u64) -> Self {
        Self {
            address,
            ..Self::const_default()
        }
    }
    const fn const_default() -> Self {
        Self {
            address: 0,
            offset: 0,
            index: 0,
            split: 0,
            split_index: 0,
            module: [0; 120],
            function: [0; 120],
            hook_type: 0,
            codepage: 0,
            length_offset: 0,
            padding: 0,
            user_value: 0,
            text_fun: 0,
            filter_fun: 0,
            embed_fun: 0,
            embed_hook_font: 0,
            line_separator: 0,
            name: [0; 60],
            hookcode: [0; 500],
            detected_codepage: 0,
            emu_addr: 0,
            jittype: JitType::PC,
        }
    }
}
