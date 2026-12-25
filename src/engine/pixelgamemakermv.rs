use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput,
};
use crate::context::HookContext;
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::params::{HookParam, HookType};

pub const AGTK_SYMBOLS: &[&str] = &[
    "?updateText@TextGui@agtk@@QAEXV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@HHMMHHM@Z",
    "?updateText@TextGui@agtk@@QAEXV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@HHMMHH@Z",
    "?updateTextRender@TextGui@agtk@@QAEXV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@HHMMHHM@Z",
    "?updateTextRender@TextGui@agtk@@QAEXV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@HHMMHH@Z",
];

pub const COCOS2D_MODULE: &str = "libcocos2d.dll";
pub const COCOS2D_SYMBOL: &str = "?getCString@__String@cocos2d@@QBEPBDXZ";

fn read_u32(addr: usize) -> usize {
    crate::engine::safe_read::u32(addr).unwrap_or(0) as usize
}

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

fn thiscall_this(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    {
        context.ecx
    }
    #[cfg(target_arch = "x86_64")]
    {
        (context.rcx as u32) as usize
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        let _ = context;
        0usize
    }
}

pub fn update_text_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let capacity = unsafe { context.read_stack_slot(6) }.unwrap_or(0);
    if capacity >= 0x10 {
        let Some(heap) = (unsafe { context.read_stack_slot(1) }) else {
            return;
        };
        buffer.assign_bytes(&read_cstr(heap, 16 * 1024));
    } else {
        let addr_of_slot1 = (context.stack as usize).wrapping_add(std::mem::size_of::<usize>());
        buffer.assign_bytes(&read_cstr(addr_of_slot1, 16 * 1024));
    }
}

pub fn get_c_string_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let this = thiscall_this(context);
    if this == 0 {
        return;
    }
    let result = this.wrapping_add(28);
    if read_u32(this.wrapping_add(48)) >= 0x10 {
        let heap = read_u32(result);
        buffer.assign_bytes(&read_cstr(heap, 16 * 1024));
    } else {
        buffer.assign_bytes(&read_cstr(result, 16 * 1024));
    }
}

pub fn get_c_string_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes();
    if all_ascii_bytes(s) {
        buffer.clear();
        return;
    }
    if let (Some(_), Some(_)) = (
        s.iter().position(|b| *b == b':'),
        s.iter().position(|b| *b == b'/'),
    ) {
        buffer.clear();
    }
}

impl HookConfig {
    fn update_text(name: &'static str) -> Self {
        Self {
            architecture: Architecture::X86,
            name,
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(update_text_text_fun),
            line_separator: &[],
        }
    }

    fn get_c_string() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "getCString",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8 | HookType::FULL_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(get_c_string_filter),
            text_fun: Some(get_c_string_text_fun),
            line_separator: &[],
        }
    }
}

fn hook_name(symbol: &str) -> &'static str {
    let trimmed = symbol.strip_prefix('?').unwrap_or(symbol);
    match trimmed.split('@').next().unwrap_or("") {
        "updateText" => "updateText",
        "updateTextRender" => "updateTextRender",
        _ => "agtk",
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PixelGameMakerMvAdapter;

impl PixelGameMakerMvAdapter {
    pub const fn name(self) -> &'static str {
        "PixelGameMakerMVplayer"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::ResourceStr("Pixel Game Maker MV player"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ExportInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let mut candidates = Vec::new();
        for symbol in AGTK_SYMBOLS {
            if let Some(export) = input.exports().iter().find(|e| e.symbol == *symbol) {
                candidates.push(HookCandidate {
                    address: export.address,
                    config: HookConfig::update_text(hook_name(symbol)),
                });
            }
        }
        if let Some(export) = input
            .exports()
            .iter()
            .find(|e| e.module.eq_ignore_ascii_case(COCOS2D_MODULE) && e.symbol == COCOS2D_SYMBOL)
        {
            candidates.push(HookCandidate {
                address: export.address,
                config: HookConfig::get_c_string(),
            });
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/pixelgamemakermv.rs"]
mod tests;
