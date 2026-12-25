#[cfg(target_arch = "x86")]
use super::ScanRange;
use super::check::{CheckBy, check, resource_contains, string_file_info_contains};
#[cfg(target_arch = "x86")]
use super::config::SplitSpec;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_funcstart_aligned};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::{HookParam, HookType};
use crate::stringutils::start_with_bytes;
use crate::text::TextReadOptions;

pub const GLYPH_MODULE: &str = "gdi32.dll";
pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

#[cfg(target_arch = "x86")]
const RETURN_SCAN_WINDOW: usize = 0x100;

#[cfg(target_arch = "x86")]
const ENGLISH_CLANNAD_FALSE_POSITIVE_SIG: &str =
    "55 8b ec 83 ec ?? a1 ?? ?? ?? ?? 33 c5 89 45 fc 8b 45 08 53 56 57 ff 35 ?? ?? ?? ?? 8b d9";

const SIG_CLANNAD: &str = "81 fe 5c 81 00 00 74 10 81 fe 9f 84 00 00 74 08 81 fe aa 84 00 00 75 ??";

const SIG_AVG3216D: &str = "8b 75 08 8a 06 3c 81 75 ?? 80 7e 01 7a";

const SIG_AVG3216D_GUARD: &str = "3c 81 ?? ?? 3c 9f ?? ?? 3c e0 ?? ?? 3c fc ?? ??";

const SIG_AVG3216D2: &str = "80 f9 81 72 05 80 f9 9f 76 ?? 80 f9 e0 72 05 80 f9 fc 76 0d";

const SIG_AVG3216D3: &str = "8a 0b 80 f9 81 72 05 80 f9 9f 76 0a 80 f9 e0 72 ?? 80 f9 fc 77 ??";

const AVG3216D_STRING_FILE_INFO: &str = "AVG32/16M/TYPE_D";

const GUARD_WINDOW: usize = 0x200;

impl HookConfig {
    pub fn reallive_clannad() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "RealLiveX",
            hook_type: HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Esi),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn avg3216d() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "avg3216d",
            hook_type: HookType::NO_CONTEXT | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: crate::text::TextReadMode::SingleChar,
                    invalid: crate::text::InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn avg3216d2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "avg3217d",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(avg3217d_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

impl HookConfig {
    pub fn avg3216d3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "avg3217d",
            hook_type: HookType::USING_CHAR | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions {
                    mode: crate::text::TextReadMode::SingleChar,
                    invalid: crate::text::InvalidEncodingPolicy::Reject,
                },
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

#[cfg(target_arch = "x86")]
impl HookConfig {
    fn reallive_dynamic() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "RealLive",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_SPLIT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(5))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

#[cfg(target_arch = "x86")]
fn live_range(low: usize, high: usize) -> Option<ScanRange> {
    let length = high.checked_sub(low)?;
    let bytes = crate::engine::safe_read::bytes(low, length)?;
    ScanRange::new(low, bytes, true)
}

fn reallive_dynamic_hook_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    #[cfg(target_arch = "x86")]
    {
        let ebp = context.hook().ebp;
        if ebp == 0 {
            return TriggerOutcome::Miss;
        }
        let Some(entry) = crate::engine::safe_read::u32(ebp.wrapping_add(4)) else {
            return TriggerOutcome::Miss;
        };
        const SUB_ESP_IMM8: [u8; 2] = [0x83, 0xec];
        const FRAME_PROLOGUE_UP_TO_SUB: [u8; 4] = [0x55, 0x8b, 0xec, 0x83];
        const PUSH_EBP_MOV_LEN: usize = 3;
        let return_address = entry as usize;
        let guard = BytePattern::must_parse(ENGLISH_CLANNAD_FALSE_POSITIVE_SIG);
        let low = return_address.saturating_sub(RETURN_SCAN_WINDOW + PUSH_EBP_MOV_LEN);
        let high = return_address.saturating_add(8 + guard.len());
        let Some(range) = live_range(low, high) else {
            return TriggerOutcome::Miss;
        };

        let floor = return_address.saturating_sub(RETURN_SCAN_WINDOW);
        let mut cursor = return_address;
        while cursor > floor {
            let Some(idx) = cursor.checked_sub(range.base) else {
                break;
            };
            if idx + 2 <= range.bytes.len()
                && range.bytes[idx] == SUB_ESP_IMM8[0]
                && range.bytes[idx + 1] == SUB_ESP_IMM8[1]
            {
                let mut hook_addr = cursor;
                if idx >= PUSH_EBP_MOV_LEN
                    && range.bytes[idx - PUSH_EBP_MOV_LEN..idx + 1] == FRAME_PROLOGUE_UP_TO_SUB
                {
                    hook_addr -= PUSH_EBP_MOV_LEN;
                }
                let Some(hook_idx) = hook_addr.checked_sub(range.base) else {
                    return TriggerOutcome::Miss;
                };
                let matched_guard = hook_idx
                    .checked_add(guard.len())
                    .filter(|&end| end <= range.bytes.len())
                    .is_some_and(|end| guard.matches(&range.bytes[hook_idx..end]));
                if matched_guard {
                    return TriggerOutcome::Miss;
                }
                context.install(HookCandidate {
                    address: hook_addr,
                    config: HookConfig::reallive_dynamic(),
                });
                return TriggerOutcome::Matched;
            }
            cursor -= 1;
        }
        TriggerOutcome::Miss
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = context;
        TriggerOutcome::Miss
    }
}

pub fn reallive_dynamic_hook_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        GLYPH_MODULE,
        GLYPH_SYMBOL,
        TriggerRearmPolicy::OnInstallFailure,
        reallive_dynamic_hook_trigger,
    )
}

pub fn avg3217d_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if start_with_bytes(buffer.as_bytes(), &[0x81, 0x7a]) {
        buffer.retain_range(2..buffer.len());
    }
}

pub fn insert_clannad_en_steam(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_CLANNAD);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::reallive_clannad(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

pub fn insert_avg3216d(input: &dyn ScanInput) -> DiscoveryResult {
    let outer = BytePattern::must_parse(SIG_AVG3216D);
    let guard = BytePattern::must_parse(SIG_AVG3216D_GUARD);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = outer.find(&range.bytes) else {
            continue;
        };
        let Some(address) =
            find_enclosing_aligned_function(range, range.base + offset, MAX_FUNCTION_SIZE)
        else {
            continue;
        };

        let Some(rel) = address.checked_sub(range.base) else {
            continue;
        };
        let window_end = (rel + GUARD_WINDOW).min(range.bytes.len());
        if guard.find(&range.bytes[rel..window_end]).is_none() {
            continue;
        }
        return DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::avg3216d(),
        }]);
    }
    DiscoveryResult::NoMatch
}

pub fn insert_avg3216d2(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_AVG3216D2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(address) = find_funcstart_aligned(range, range.base + offset, GUARD_WINDOW) else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::avg3216d2(),
        }]);
    }
    DiscoveryResult::NoMatch
}

pub fn insert_avg3216d3(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_AVG3216D3);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(address) = find_funcstart_aligned(range, range.base + offset, 0x100) else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::avg3216d3(),
        }]);
    }
    DiscoveryResult::NoMatch
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RealliveAdapter;

impl RealliveAdapter {
    pub const fn name(self) -> &'static str {
        "Reallive"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        let files = check(
            &CheckBy::FileAny(&["Reallive.exe", "REALLIVEDATA\\Start.ini"]),
            input,
        );
        let resources = resource_contains(input, "RealLive Engine")
            && resource_contains(input, "VisualArt's RealLiveSystem");
        if files || resources {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        insert_clannad_en_steam(input)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RealliveOldAdapter;

impl RealliveOldAdapter {
    pub const fn name(self) -> &'static str {
        "Reallive_old"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(
            &CheckBy::FileAll(&[
                "G00\\*.g00",
                "bgm\\*.nwa",
                "koe\\*",
                "wav\\*",
                "sys\\*",
                "PDT\\*",
                "Gameexe.ini",
            ]),
            input,
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        insert_clannad_en_steam(input)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RealliveXAdapter;

impl RealliveXAdapter {
    pub const fn name(self) -> &'static str {
        "RealliveX"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::ResourceStr("RealLive"), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        insert_clannad_en_steam(input)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Avg3216dAdapter;

impl Avg3216dAdapter {
    pub const fn name(self) -> &'static str {
        "avg3216d"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(
            &CheckBy::FileAll(&["koe\\*.koe", "PDT\\*.pdt", "Gameexe.ini"]),
            input,
        ) || string_file_info_contains(input, AVG3216D_STRING_FILE_INFO)
        {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        super::config::first_success(vec![
            Box::new(|| insert_avg3216d(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(|| {
                super::config::run_all_strategies(vec![
                    Box::new(|| insert_avg3216d3(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| insert_avg3216d2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                ])
            }) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

super::impl_engine_adapter!(Avg3216dAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/reallive.rs"]
mod tests;
