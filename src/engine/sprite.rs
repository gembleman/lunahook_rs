use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::find_enclosing_aligned_function;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

pub const SPRITE_SIG: &str = "83 F8 40 74 ?? 83 F8 43 74 ?? 83 ?? FF EB ?? 8D 45 F8 ?? ?? ?? E8 ?? ?? ?? ?? 89 45 F0 8D 45 F4 50 ?? E8 ?? ?? ?? ??";

const SPRITE_CALL1_DISP: usize = 22;
const SPRITE_CALL2_DISP: usize = 35;

pub const FLASH_ASSET_SIG: &str = "56 57 6A FF FF 75 08 53 68 E4 04 00 00 FF 15 ?? ?? ?? ??";

pub const DIRAPI_SIG: &str = "8B BC 24 18 01 00 00 85 FF 0F 8C ?? ?? ?? ?? 8B AC 24 14 01 00 00 8B 55 04 2B D7 85 D2 0F 8E ?? ?? ?? ?? 8B 45 00 85 C0 0F 84 ?? ?? ?? ?? 50 E8 ?? ?? ?? ??";

pub const TEXTXTRA_SIG: &str =
    "FF 75 18 8D 88 B8 00 00 00 FF 75 14 FF 75 10 FF 75 0C E8 ?? ?? ?? ?? 66 85 C0 74";

pub const TEXTXTRA2_SIG: &str = "55 8B EC 56 8B 75 08 8B 46 04 66 8B 48 32 51 6A 00 FF 75 18 FF 75 14 FF 75 10 FF 75 0C FF 70 24 E8 ?? ?? ?? ?? 66 85 C0 74 ??";

pub fn flash_asset_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static IDX: AtomicUsize = AtomicUsize::new(0);
    if IDX.fetch_add(1, Ordering::Relaxed) % 2 == 1 {
        buffer.clear();
    }
}

pub fn dirapi_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::Mutex;
    static LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let s = buffer.as_bytes();
    let mut last = LAST.lock().expect("dirapi filter mutex");
    if *last == s {
        buffer.clear();
        return;
    }
    *last = s.to_vec();
}

impl HookConfig {
    pub fn sprite() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Sprite",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn flash_asset() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Flash Asset",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(flash_asset_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn dirapi() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "dirapi",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(dirapi_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn text_xtra() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TextXtra",
            hook_type: HookType::USING_STRING | HookType::CODEC_UTF8,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn text_xtra2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "TextXtra2",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SpriteAdapter;

impl SpriteAdapter {
    pub const fn name(self) -> &'static str {
        "Sprite"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("TextXtra.x32").matches_any(input)
                || FileEvidence::parse("*.cct").matches_any(input)
        })
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let match_sprite = FileEvidence::parse("TextXtra.x32").matches_any(input)
            || FileEvidence::parse("*.cct").matches_any(input);

        if match_sprite {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();
        let pat_sprite = BytePattern::must_parse(SPRITE_SIG);
        let pat_flash = BytePattern::must_parse(FLASH_ASSET_SIG);
        let pat_dirapi = BytePattern::must_parse(DIRAPI_SIG);
        let pat1 = BytePattern::must_parse(TEXTXTRA_SIG);
        let pat2 = BytePattern::must_parse(TEXTXTRA2_SIG);

        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_sprite.scan(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let read_rel = |disp: usize| -> Option<i32> {
                    let bytes = range.bytes.get(offset + disp..offset + disp + 4)?;
                    Some(i32::from_le_bytes(bytes.try_into().expect("4-byte rel32")))
                };
                let (Some(rel1), Some(rel2)) =
                    (read_rel(SPRITE_CALL1_DISP), read_rel(SPRITE_CALL2_DISP))
                else {
                    continue;
                };
                let target1 = (addr + SPRITE_CALL1_DISP).wrapping_add_signed(rel1 as isize);
                let target2 = (addr + SPRITE_CALL2_DISP).wrapping_add_signed(rel2 as isize);
                if target1 != target2 {
                    continue;
                }

                if let Some(hook_at) = addr.checked_add(pat_sprite.len()) {
                    candidates.push(HookCandidate {
                        address: hook_at,
                        config: HookConfig::sprite(),
                    });
                }
            }

            for offset in pat_flash.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + pat_flash.len()) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::flash_asset(),
                    });
                }
            }

            for offset in pat_dirapi.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + pat_dirapi.len()) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::dirapi(),
                    });
                }
            }

            for offset in pat1.scan(&range.bytes) {
                if let Some(fn_addr) = range
                    .base
                    .checked_add(offset)
                    .and_then(|addr| find_enclosing_aligned_function(range, addr, 0x100))
                {
                    candidates.push(HookCandidate {
                        address: fn_addr,
                        config: HookConfig::text_xtra(),
                    });
                }
            }

            for offset in pat2.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::text_xtra2(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(SpriteAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/sprite.rs"]
mod tests;
