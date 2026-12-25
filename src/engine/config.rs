use crate::discovery::BytePattern;
use crate::embed::HookFontType;
use crate::params::{FilterFun, HookParam, HookType, TextFun};
use crate::text::TextReadOptions;

use super::scan::reverse_find_in_range;
use super::{Architecture, DiscoveryResult, ScanRange};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct X64StackSlot(pub usize);

impl X64StackSlot {
    pub const fn byte_offset(self) -> Option<usize> {
        self.0.checked_mul(8)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct X86StackSlot(pub usize);

impl X86StackSlot {
    pub const fn byte_offset(self) -> Option<usize> {
        self.0.checked_mul(4)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackSlot {
    X64(X64StackSlot),
    X86(X86StackSlot),
}

impl StackSlot {
    pub const fn byte_offset(self) -> Option<usize> {
        match self {
            Self::X64(slot) => slot.byte_offset(),
            Self::X86(slot) => slot.byte_offset(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Register {
    R15,
    R14,
    R13,
    R12,
    R11,
    R10,
    R9,
    R8,
    Rdi,
    Rsi,
    Rbp,
    Rsp,
    Rdx,
    Rcx,
    Rbx,
    Rax,

    Eax,
    Ecx,
    Edx,
    Ebx,
    Esp,
    Ebp,
    Esi,
    Edi,
}

impl Register {
    const fn field_offset(self) -> i32 {
        match self {
            Self::R15 => 0,
            Self::R14 => 8,
            Self::R13 => 16,
            Self::R12 => 24,
            Self::R11 => 32,
            Self::R10 => 40,
            Self::R9 => 48,
            Self::R8 => 56,
            Self::Rdi => 64,
            Self::Rsi => 72,
            Self::Rbp => 80,
            Self::Rsp => 88,
            Self::Rdx => 96,
            Self::Rcx => 104,
            Self::Rbx => 112,
            Self::Rax => 120,

            Self::Edi => 4,
            Self::Esi => 8,
            Self::Ebp => 12,
            Self::Esp => 16,
            Self::Ebx => 20,
            Self::Edx => 24,
            Self::Ecx => 28,
            Self::Eax => 32,
        }
    }

    const fn base_field_offset(self) -> i32 {
        match self {
            Self::R15
            | Self::R14
            | Self::R13
            | Self::R12
            | Self::R11
            | Self::R10
            | Self::R9
            | Self::R8
            | Self::Rdi
            | Self::Rsi
            | Self::Rbp
            | Self::Rsp
            | Self::Rdx
            | Self::Rcx
            | Self::Rbx
            | Self::Rax => 136,
            Self::Eax
            | Self::Ecx
            | Self::Edx
            | Self::Ebx
            | Self::Esp
            | Self::Ebp
            | Self::Esi
            | Self::Edi => 40,
        }
    }

    pub const fn reg_offset(self) -> i32 {
        self.field_offset() - self.base_field_offset()
    }

    pub const fn from_reg_word_offset(word_offset: i32) -> Option<Self> {
        match word_offset.checked_mul(std::mem::size_of::<usize>() as i32) {
            Some(offset) => Self::from_reg_offset(offset),
            None => None,
        }
    }

    pub const fn from_reg_offset(offset: i32) -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        const REGISTERS: [Register; 16] = [
            Register::R15,
            Register::R14,
            Register::R13,
            Register::R12,
            Register::R11,
            Register::R10,
            Register::R9,
            Register::R8,
            Register::Rdi,
            Register::Rsi,
            Register::Rbp,
            Register::Rsp,
            Register::Rdx,
            Register::Rcx,
            Register::Rbx,
            Register::Rax,
        ];
        #[cfg(target_arch = "x86")]
        const REGISTERS: [Register; 8] = [
            Register::Edi,
            Register::Esi,
            Register::Ebp,
            Register::Esp,
            Register::Ebx,
            Register::Edx,
            Register::Ecx,
            Register::Eax,
        ];
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        const REGISTERS: [Register; 0] = [];
        let mut index = 0;
        while index < REGISTERS.len() {
            if REGISTERS[index].reg_offset() == offset {
                return Some(REGISTERS[index]);
            }
            index += 1;
        }
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceEncoding {
    Ansi { codepage: u32 },
    Utf8,
    Utf16,

    Utf32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtractionSource {
    Stack(StackSlot),
    Register(Register),

    BaseOffset(i32),

    DirectRead,
}

impl ExtractionSource {
    pub fn hook_offset(self) -> Option<i32> {
        match self {
            Self::Stack(slot) => slot.byte_offset()?.try_into().ok(),
            Self::Register(register) => Some(register.reg_offset()),
            Self::BaseOffset(offset) => Some(offset),
            Self::DirectRead => None,
        }
    }

    pub const fn stack_slot(self) -> Option<StackSlot> {
        match self {
            Self::Stack(slot) => Some(slot),
            Self::Register(_) | Self::BaseOffset(_) | Self::DirectRead => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Indirection {
    #[default]
    Direct,

    Indirect {
        index: i32,
    },
}

pub type LengthOffset = std::num::NonZeroI16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtractionSpec {
    pub source: ExtractionSource,
    pub encoding: SourceEncoding,
    pub read: TextReadOptions,

    pub indirect: Indirection,

    pub length_offset: Option<LengthOffset>,

    pub padding: u64,
}

impl ExtractionSpec {
    pub const fn new(
        source: ExtractionSource,
        encoding: SourceEncoding,
        indirect: Indirection,
    ) -> Self {
        Self {
            source,
            encoding,
            read: TextReadOptions::null_terminated(16 * 1024),
            indirect,
            length_offset: None,
            padding: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SplitSpec {
    pub source: ExtractionSource,

    pub indirect: Option<i32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(unpredictable_function_pointer_comparisons)]
pub struct HookConfig {
    pub architecture: Architecture,
    pub name: &'static str,
    pub hook_type: HookType,
    pub extraction: ExtractionSpec,

    pub split: Option<SplitSpec>,

    pub filter: Option<FilterFun>,

    pub text_fun: Option<TextFun>,

    pub line_separator: &'static [u16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EmbedOp {
    PointerToMemory {
        slot_address: usize,
        buffer: Vec<u8>,
    },
    PointerToRegister {
        register: Register,
        buffer: Vec<u8>,
    },
    InPlace {
        address: usize,
        bytes: Vec<u8>,
    },
    RegisterValue {
        register: Register,
        value: usize,
    },
    PointerToRegisterAt {
        register: Register,
        buffer: Vec<u8>,
        offset: usize,
    },
}

pub(crate) struct EmbedWrite {
    pub ops: Vec<EmbedOp>,
}

impl EmbedWrite {
    pub(crate) fn memory(slot_address: usize, buffer: Vec<u8>) -> Self {
        Self {
            ops: vec![EmbedOp::PointerToMemory {
                slot_address,
                buffer,
            }],
        }
    }

    pub(crate) fn register(register: Register, buffer: Vec<u8>) -> Self {
        Self {
            ops: vec![EmbedOp::PointerToRegister { register, buffer }],
        }
    }

    pub(crate) fn in_place(address: usize, bytes: Vec<u8>) -> Self {
        Self {
            ops: vec![EmbedOp::InPlace { address, bytes }],
        }
    }

    pub(crate) fn register_at(register: Register, buffer: Vec<u8>, offset: usize) -> Self {
        Self {
            ops: vec![EmbedOp::PointerToRegisterAt {
                register,
                buffer,
                offset,
            }],
        }
    }
}

pub(crate) type EmbedFun =
    fn(&HookConfig, &crate::context::HookContext, &[u8]) -> Option<EmbedWrite>;

impl HookConfig {
    pub const fn is_direct_read(&self) -> bool {
        matches!(self.extraction.source, ExtractionSource::DirectRead)
    }

    pub(crate) fn embed_hook_font(&self) -> HookFontType {
        if !self.hook_type.contains(HookType::EMBED_ABLE) {
            return HookFontType::empty();
        }
        match self.name {
            "BGI" if self.hook_type.contains(HookType::CODEC_UTF16) => {
                HookFontType::F_TEXTOUT_W | HookFontType::F_GET_TEXT_EXTENT_POINT32_W
            }
            "EmbedBGI" => HookFontType::F_TEXTOUT_A | HookFontType::F_TEXTOUT_W,
            "TanukiSoft" | "H_do_C" | "Anim" | "Anim2" => HookFontType::F_GET_GLYPH_OUTLINE_A,
            "EmbedMinori" => HookFontType::F_GET_GLYPH_OUTLINE_A,
            "Azurite" => HookFontType::F_TEXTOUT_A,
            "EmbedCMVS" | "EmbedCMVS_2" => HookFontType::F_GET_GLYPH_OUTLINE_A,
            "Cotopha5" | "EntisGLS" if self.hook_type.contains(HookType::CODEC_UTF16) => {
                HookFontType::F_GET_GLYPH_OUTLINE_W
            }
            "Retouch1" | "Retouch2" | "RetouchHistory" => {
                crate::engine::retouch::RETOUCH_EMBED_HOOK_FONT
            }
            "ARCGameEngine" | "ARCGameEngine_other" => {
                crate::engine::eushully::EUSHOLLY_EMBED_HOOK_FONT
            }
            "Krkr2wcs" => {
                HookFontType::F_GET_TEXT_EXTENT_POINT32_W | HookFontType::F_GET_GLYPH_OUTLINE_W
            }
            "EmbedCircus" => HookFontType::F_GET_GLYPH_OUTLINE_A,
            "SystemAoiA" => HookFontType::F_DRAWTEXT_EX_A,
            "elf5" => HookFontType::F_TEXTOUT_A,
            "EmbedElf" => HookFontType::F_TEXTOUT_A,
            "EmbedTaskforce" => HookFontType::F_GET_GLYPH_OUTLINE_A,
            "EmbedGXP" | "EmbedGXP2" => HookFontType::F_GET_GLYPH_OUTLINE_W,
            "EmbedSilkys" => HookFontType::F_GET_GLYPH_OUTLINE_A,
            "EmbedWaffle_name" | "EmbedWaffle_Scenario" => {
                HookFontType::F_TEXTOUT_A | HookFontType::F_GET_TEXT_EXTENT_POINT32_A
            }
            "waffle8" => HookFontType::F_TEXTOUT_A | HookFontType::F_GET_TEXT_EXTENT_POINT32_A,
            "bishop" => HookFontType::F_GET_GLYPH_OUTLINE_W,
            "Debonosu" => {
                HookFontType::F_MULTIBYTE_TO_WIDE_CHAR | HookFontType::F_GET_TEXT_EXTENT_POINT32_A
            }
            "EmbedQLIE" => HookFontType::F_EXTTEXTOUT_A | HookFontType::F_GET_TEXT_EXTENT_POINT32_A,
            "EmbedShinario" => HookFontType::F_GET_GLYPH_OUTLINE_A,
            "EMbedUnicorn" | "EMbedUnicornOther" => HookFontType::F_GET_GLYPH_OUTLINE_A,
            "EmbedRGSS3" => HookFontType::F_GET_GLYPH_OUTLINE_W,
            "EmbedRGSS3Choice" => HookFontType::F_GET_GLYPH_OUTLINE_W,
            "EmbedRGSS3Other" => HookFontType::F_GET_GLYPH_OUTLINE_W,
            "XUSE" => HookFontType::F_GET_GLYPH_OUTLINE_A | HookFontType::DISABLE_FONT_SWITCH,
            _ => HookFontType::empty(),
        }
    }

    pub(crate) fn embed_fun(&self) -> Option<EmbedFun> {
        match self.name {
            "R11" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::r11::r11_embed_callback)
            }
            "EmbedMinori" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::minori::minori_embed_callback)
            }
            "EmbedBGI" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::bgi_x86::bgi_embed_callback)
            }
            "Escude" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::escude::escude_embed_callback)
            }
            "EmbedWillplusW1" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus_x86::willplus_w1_embed_callback)
            }
            "EmbedWillplusW2" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus_x86::willplus_w2_embed_callback)
            }
            "EmbedWillplusW3" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus_x86::willplus_w3_embed_callback)
            }
            "EmbedWillplusW4" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus_x86::willplus_w4_embed_callback)
            }
            "EmbedWillplus3" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus_x86::willplus3_embed_callback)
            }
            "WillPlus_1.9.9.15" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus_x86::willplus_19915_embed_callback)
            }
            "WillPlus.1.6.1.0" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus_x86::willplus_1610_embed_callback)
            }
            "WillPlus_2.1.0" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus::willplus_embed_callback)
            }
            "ADVSystem"
                if self.hook_type.contains(HookType::EMBED_ABLE)
                    && matches!(
                        self.extraction.source,
                        ExtractionSource::Register(Register::Esi)
                    ) =>
            {
                Some(crate::engine::advsystem::advsystem_prolog_embed_callback)
            }
            "ADVSystem"
                if self.hook_type.contains(HookType::EMBED_ABLE)
                    && matches!(
                        self.extraction.source,
                        ExtractionSource::Register(Register::Edi)
                    ) =>
            {
                Some(crate::engine::advsystem::advsystem_text_embed_callback)
            }
            "dcold_TEXT" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::circus::dcold_text_embed_callback)
            }
            "EmbedCS2" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::catsystem::catsystem_cs2_embed_callback)
            }
            "EmbedLucifen" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::lucifen::lucifen_scenario_embed_callback)
            }
            "LucifenEmbed" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::lucifen::lucifen_navel_embed_callback)
            }
            "lucifen_choice" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::lucifen::lucifen_choice_embed_callback)
            }
            "Embedlucifen2" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::lucifen::embed_lucifen2_embed_callback)
            }
            "SystemAoiW" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::systemaoi::systemaoi_w_embed_callback)
            }
            "SystemAoiExW" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::systemaoi::systemaoi_ex_w_embed_callback)
            }
            "Pal"
                if self.hook_type.contains(HookType::EMBED_ABLE)
                    && matches!(
                        self.extraction.source,
                        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2)))
                    ) =>
            {
                Some(crate::engine::pal::pal_new1_embed_callback)
            }
            "EmbedWillplusA" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus_x86::willplus_a_embed_callback)
            }
            "EmbedWolf" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::wolf::embed_wolf_embed_callback)
            }
            "EmbedSiglus" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::siglus::embed_siglus_embed_callback)
            }
            "EmbedSiglus2"
                if self.hook_type.contains(HookType::EMBED_ABLE)
                    && matches!(
                        self.extraction.source,
                        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0)))
                    ) =>
            {
                Some(crate::engine::siglus::embed_siglus2_other_embed_callback)
            }
            "EmbedSiglus2"
                if self.hook_type.contains(HookType::EMBED_ABLE)
                    && matches!(
                        self.extraction.source,
                        ExtractionSource::Register(Register::Ecx)
                    ) =>
            {
                Some(crate::engine::siglus::embed_siglus2_h3t_embed_callback)
            }
            "EmbedSiglus2_1" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::siglus::embed_siglus2_1_embed_callback)
            }
            "waffle5" | "waffle8" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::waffle::waffle5_embed_callback)
            }
            "WillPlus5" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::willplus_x86::willplus5_embed_callback)
            }
            "sakanagldll"
                if self.hook_type.contains(HookType::EMBED_ABLE)
                    && self.architecture == Architecture::X64 =>
            {
                Some(crate::engine::sakanagl::sakanagl_embed_callback)
            }
            "python2" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::python2::python2_embed_callback)
            }
            "python3" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::python3::python3_embed_callback)
            }
            "mono_csharp" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::mono::mono_csharp_embed_callback)
            }
            "Krkr2wcs" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::kirikiri32::krkr2wcs_embed_callback)
            }
            "EmbedKrkr2" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::kirikiri32::krkr2_embed_callback)
            }
            "SystemAoiA" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::systemaoi::systemaoi_a_embed_callback)
            }
            "SilkysX" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::silkysveryveryold::silkysx_embed_callback)
            }
            "EmbedCircus" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::circus::circus_embed_callback)
            }
            "HorkEye" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::horkeye::horkeye_embed_callback)
            }
            "HorkEye2" | "HorkEye3" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::horkeye::horkeye_offset1_embed_callback)
            }
            "HorkEye4" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::horkeye::horkeye4_embed_callback)
            }
            "elf5" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::elf::elf5_embed_callback)
            }
            "EmbedElf" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::elf::embed_elf_embed_callback)
            }
            "EmbedTaskforce" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::taskforce2::taskforce2_embed_callback)
            }
            "EmbedLeaf" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::leaf::leaf_embed_hook2a)
            }
            "EmbedGXP" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::gxp::gxp1_embed_callback)
            }
            "EmbedGXP2" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::gxp::gxp2_embed_callback)
            }
            "EmbedSilkys" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::silkys::silkys_embed_callback)
            }
            "EmbedWaffle_name" | "EmbedWaffle_Scenario"
                if self.hook_type.contains(HookType::EMBED_ABLE) =>
            {
                Some(crate::engine::waffle::embed_waffle_scenario_embed_callback)
            }
            "bishop" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::bishop::bishop_embed_callback)
            }
            "Debonosu" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::debonosu::debonosu_scenario_embed_callback)
            }
            "EmbedQLIE" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::qlie::qlie_embed_callback)
            }
            "EmbedShinario" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::shinario::shinario_scenario_embed_callback)
            }
            "EmbedMalie" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::malie::malie_scenario_embed_callback)
            }
            "EMbedUnicorn" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::unicorn::unicorn_embed_callback)
            }
            "EMbedUnicornOther" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::unicorn::unicorn_other_embed_callback)
            }
            "EmbedRGSS3" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::rpgmaker_rgss3::rgss3_embed_callback)
            }
            "EmbedRGSS3Choice" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::rpgmaker_rgss3::rgss3_choice_embed_callback)
            }
            "EmbedRGSS3Other" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::rpgmaker_rgss3::rgss3_other_embed_callback)
            }
            "EmbedSysmtem44" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::system4x::embed_system44_embed_callback)
            }
            "EMBEDLUNA" if self.hook_type.contains(HookType::EMBED_ABLE) => {
                Some(crate::engine::lunasoft::lunasoft_embed_callback)
            }
            "nwjs/electron rpgmakermv/tyranoscript"
                if self.hook_type.contains(HookType::EMBED_ABLE)
                    && crate::engine::v8::is_v8_clipboard_source(self.extraction.source) =>
            {
                Some(crate::engine::v8::v8_clipboard_embed_callback)
            }
            "nwjs/electron rpgmakermv/tyranoscript"
                if self.hook_type.contains(HookType::EMBED_ABLE)
                    && crate::engine::v8::is_v8_content_bypass_source(self.extraction.source) =>
            {
                Some(crate::engine::v8::v8_content_bypass_embed_callback)
            }
            _ => None,
        }
    }

    pub(crate) const EMBED_FUN_NAMES: &[&str] = &[
        "R11",
        "EmbedMinori",
        "EmbedBGI",
        "Escude",
        "EmbedWillplusW1",
        "EmbedWillplusW2",
        "EmbedWillplusW3",
        "EmbedWillplusW4",
        "EmbedWillplus3",
        "WillPlus_1.9.9.15",
        "WillPlus.1.6.1.0",
        "WillPlus_2.1.0",
        "ADVSystem",
        "dcold_TEXT",
        "EmbedCS2",
        "EmbedLucifen",
        "LucifenEmbed",
        "lucifen_choice",
        "Embedlucifen2",
        "SystemAoiW",
        "SystemAoiExW",
        "Pal",
        "EmbedWillplusA",
        "EmbedWolf",
        "EmbedSiglus",
        "EmbedSiglus2",
        "EmbedSiglus2_1",
        "waffle5",
        "waffle8",
        "WillPlus5",
        "sakanagldll",
        "python2",
        "python3",
        "mono_csharp",
        "Krkr2wcs",
        "EmbedKrkr2",
        "SystemAoiA",
        "SilkysX",
        "EmbedCircus",
        "HorkEye",
        "HorkEye2",
        "HorkEye3",
        "HorkEye4",
        "elf5",
        "EmbedElf",
        "EmbedTaskforce",
        "EmbedLeaf",
        "EmbedGXP",
        "EmbedGXP2",
        "EmbedSilkys",
        "EmbedWaffle_name",
        "EmbedWaffle_Scenario",
        "bishop",
        "Debonosu",
        "EmbedQLIE",
        "EmbedShinario",
        "EmbedMalie",
        "EMbedUnicorn",
        "EMbedUnicornOther",
        "EmbedRGSS3",
        "EmbedRGSS3Choice",
        "EmbedRGSS3Other",
        "EmbedSysmtem44",
        "EMBEDLUNA",
        "nwjs/electron rpgmakermv/tyranoscript",
    ];

    pub fn hook_param(self, address: usize) -> Option<HookParam> {
        let offset = match self.extraction.source {
            ExtractionSource::DirectRead => 0,
            source => source.hook_offset()?,
        };
        let mut param = HookParam::new(address);
        param.offset = offset;

        let mut flags = self.hook_type;

        if flags.contains(HookType::FULL_STRING) {
            flags |= HookType::USING_STRING;
        }

        if let Indirection::Indirect { index } = self.extraction.indirect {
            flags |= HookType::DATA_INDIRECT;
            param.index = index;
        }

        if let Some(split) = self.split {
            flags |= HookType::USING_SPLIT;
            param.split = split.source.hook_offset()?;
            if let Some(split_index) = split.indirect {
                flags |= HookType::SPLIT_INDIRECT;
                param.split_index = split_index;
            }
        }

        if let Some(length_offset) = self.extraction.length_offset {
            param.length_offset = length_offset.get();
        }

        param.padding = self.extraction.padding;
        param.embed_hook_font = self.embed_hook_font();

        param.filter_fun = self.filter;
        param.text_fun = self.text_fun;
        param.line_separator_units = self.line_separator;

        if let SourceEncoding::Ansi { codepage } = self.extraction.encoding {
            param.codepage = codepage;
        }

        param.flags = flags;
        for (destination, source) in param.name.iter_mut().zip(self.name.bytes()) {
            *destination = source;
        }
        Some(param)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HookCandidate {
    pub address: usize,
    pub config: HookConfig,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressResolution {
    MatchOffset,

    EnclosingAlignedFunction {
        back_range: usize,
    },

    ExportAddress,

    MatchPlusConstant {
        constant: i64,
    },

    ReverseScanPrologue {
        prologue: &'static [u8],
        back_range: usize,
        constant: i64,
    },
}

pub fn resolve_scan_match(
    rule: AddressResolution,
    range: &ScanRange,
    match_address: usize,
) -> Option<usize> {
    match rule {
        AddressResolution::MatchOffset => Some(match_address),
        AddressResolution::EnclosingAlignedFunction { back_range } => {
            super::scan::find_enclosing_aligned_function(range, match_address, back_range)
        }
        AddressResolution::MatchPlusConstant { constant } => {
            let base = i64::try_from(match_address).ok()?;
            let resolved = base.checked_add(constant)?;
            usize::try_from(resolved).ok()
        }
        AddressResolution::ReverseScanPrologue {
            prologue,
            back_range,
            constant,
        } => {
            let pattern =
                BytePattern::from_bytes_mask(prologue, &vec![u8::MAX; prologue.len()]).ok()?;
            let prologue_start = reverse_find_in_range(&pattern, range, match_address, back_range)?;
            let base = i64::try_from(prologue_start).ok()?;
            usize::try_from(base.checked_add(constant)?).ok()
        }
        AddressResolution::ExportAddress => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachStrategy {
    pub name: &'static str,
    pub resolution: AddressResolution,
    pub config: HookConfig,
}

pub fn first_success<C>(
    strategies: impl IntoIterator<Item = impl FnOnce() -> DiscoveryResult<C>>,
) -> DiscoveryResult<C> {
    for strategy in strategies {
        match strategy() {
            DiscoveryResult::NoMatch => continue,
            found_or_unsupported => return found_or_unsupported,
        }
    }
    DiscoveryResult::NoMatch
}

pub fn run_all_strategies<C>(
    strategies: impl IntoIterator<Item = impl FnOnce() -> DiscoveryResult<C>>,
) -> DiscoveryResult<C> {
    let mut candidates = Vec::new();
    let mut unsupported = None;
    for strategy in strategies {
        match strategy() {
            DiscoveryResult::Found(mut found) => candidates.append(&mut found),
            DiscoveryResult::Unsupported { required, actual } => {
                unsupported.get_or_insert(DiscoveryResult::Unsupported { required, actual });
            }
            DiscoveryResult::NoMatch => {}
        }
    }
    if candidates.is_empty() {
        unsupported.unwrap_or(DiscoveryResult::NoMatch)
    } else {
        DiscoveryResult::Found(candidates)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/config.rs"]
mod tests;
