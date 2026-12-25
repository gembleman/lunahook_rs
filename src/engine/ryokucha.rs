use super::check::{FileEvidence, check_file_all};
use super::config::{
    AddressResolution, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, StackSlot, X86StackSlot,
};
#[cfg(target_arch = "x86")]
use super::pipeline::extract_without_text_fun;
use super::scan::{MAX_FUNCTION_SIZE, find_xref_reverse_checkcallop};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
#[cfg(target_arch = "x86")]
use crate::context::HookContext;
use crate::discovery::BytePattern;
#[cfg(target_arch = "x86")]
use crate::filters::FilterBuffer;
#[cfg(target_arch = "x86")]
use crate::install::ProcessMemoryReader;
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
#[cfg(target_arch = "x86")]
use crate::params::HookParam;
use crate::params::HookType;
use crate::text::TextReadOptions;
#[cfg(target_arch = "x86")]
use crate::text::{InvalidEncodingPolicy, TextReadMode};
#[cfg(target_arch = "x86")]
use std::sync::atomic::{AtomicU8, Ordering};

const RYOKUCHA2_SIG: &str = "8B ?? ?? 2B D1 C1 FA 02 3B D0 76";

const SCENARIO_SIG: &str = "74 14 5F B0 01 5B 8B 4D F4";

const SCENARIO_W_DISTANCE: i64 = -50;

const SUTAJIORYOKUTYA_SIG: &str = "C1 E8 02 25 01 FF FF FF 89 45 ??";

const IYASHIKEI_SIG: &str = "6A FF 68 ?? ?? ?? ?? 64 A1 00 00 00 00 50 83 EC 08 56 A1 08 6E 6B 00 33 C4 50 8D 44 24 ?? 64 A3 00 00 00 00 8B F1 8B 44 24 ?? 50 8D 4C 24 ?? 51 8B CE E8 ?? ?? ?? ??";

impl HookConfig {
    pub fn ryokucha2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "sutajioryokutya",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(ryokucha2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn scenario_player_w() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ScenarioPlayerW",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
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

    pub fn scenario_player_a() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "ScenarioPlayerA",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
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

    pub fn sutajioryokutya_w() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "sutajioryokutyaW",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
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

    pub fn iyashikei() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Iyashikei",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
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
}

fn scenario_player_main(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pat = BytePattern::must_parse(SCENARIO_SIG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(match_address) = range.base.checked_add(offset) else {
            continue;
        };

        let Some(address) = super::config::resolve_scan_match(
            AddressResolution::EnclosingAlignedFunction { back_range: 80 },
            range,
            match_address,
        ) else {
            continue;
        };

        let Some(idx) = address.checked_sub(range.base) else {
            continue;
        };
        if range.bytes.get(idx) != Some(&0x55) {
            continue;
        }
        let distance = address as i64 - match_address as i64;
        let config = if distance == SCENARIO_W_DISTANCE {
            HookConfig::scenario_player_w()
        } else {
            HookConfig::scenario_player_a()
        };
        return Some(HookCandidate { address, config });
    }
    None
}

fn scenario_player_xref(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pat = BytePattern::must_parse(SUTAJIORYOKUTYA_SIG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(match_address) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(faddr) = super::config::resolve_scan_match(
            AddressResolution::EnclosingAlignedFunction {
                back_range: MAX_FUNCTION_SIZE,
            },
            range,
            match_address,
        ) else {
            continue;
        };

        let Some(from) = faddr.checked_sub(0x1000) else {
            continue;
        };
        let mut xrefs = find_xref_reverse_checkcallop(range, faddr, from, faddr, 0xe9);
        if xrefs.len() != 1 {
            continue;
        }
        let xaddr = xrefs.remove(0);
        let Some(address) = super::config::resolve_scan_match(
            AddressResolution::EnclosingAlignedFunction {
                back_range: MAX_FUNCTION_SIZE,
            },
            range,
            xaddr,
        ) else {
            continue;
        };
        return Some(HookCandidate {
            address,
            config: HookConfig::sutajioryokutya_w(),
        });
    }
    None
}

fn scenario_player_iyashikei(input: &dyn ScanInput) -> Option<HookCandidate> {
    let pat = BytePattern::must_parse(IYASHIKEI_SIG);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(address) = range.base.checked_add(offset) else {
            continue;
        };
        return Some(HookCandidate {
            address,
            config: HookConfig::iyashikei(),
        });
    }
    None
}

pub fn ryokucha2_filter(buffer: &mut crate::filters::FilterBuffer, _hp: &crate::params::HookParam) {
    if buffer.as_bytes().first() == Some(&b'#') {
        buffer.clear();
    }
}

pub const GLYPH_A_MODULE: &str = "gdi32.dll";
pub const GLYPH_A_SYMBOL: &str = "GetGlyphOutlineA";

#[cfg(target_arch = "x86")]
fn ryokucha_special_text_fun(
    context: &HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let latch = RYOKUCHA_SLOT.load(Ordering::Acquire);
    if latch == RYOKUCHA_SLOT_NONE {
        for index in 1..5 {
            let Some(value) = (unsafe { context.read_stack_slot(index) }) else {
                break;
            };
            if is_double_byte_char(value) {
                let word = value as u16;
                buffer.assign_bytes(&word.to_le_bytes());
                *split = None;
                RYOKUCHA_SLOT.store(index as u8, Ordering::Release);
                return;
            }
        }
        return;
    }

    let slot = latch as usize;
    let resolved = ryokucha_resolved_config(slot);
    let Some(resolved_hp) = resolved.hook_param(hp.address) else {
        return;
    };
    if let Ok((resolved_buffer, resolved_split)) =
        extract_without_text_fun(&resolved, &resolved_hp, context, &ProcessMemoryReader)
    {
        *buffer = resolved_buffer;
        *split = resolved_split;
    }
}

#[cfg(target_arch = "x86")]
fn is_double_byte_char(value: usize) -> bool {
    (value >> 16) == 0 && (value >> 8) != 0
}

#[cfg(target_arch = "x86")]
static RYOKUCHA_SLOT: AtomicU8 = AtomicU8::new(0);

#[cfg(target_arch = "x86")]
const RYOKUCHA_SLOT_NONE: u8 = 0;

#[cfg(target_arch = "x86")]
fn ryokucha_resolved_config(slot: usize) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "StudioRyokucha",
        hook_type: HookType::CODEC_ANSI_BE | HookType::USING_CHAR,
        extraction: ExtractionSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(slot))),
            encoding: SourceEncoding::Ansi { codepage: 0 },
            read: TextReadOptions {
                mode: TextReadMode::SingleChar,
                invalid: InvalidEncodingPolicy::Reject,
            },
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

#[cfg(target_arch = "x86")]
fn ryokucha_dynamic_trigger_config() -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name: "StudioRyokucha",
        hook_type: HookType::CODEC_ANSI_BE | HookType::USING_CHAR,
        extraction: ExtractionSpec::new(
            ExtractionSource::BaseOffset(0),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: Some(ryokucha_special_text_fun),
        line_separator: &[],
    }
}

#[cfg(target_arch = "x86")]
fn ryokucha_dynamic_insert_address(
    node: usize,
    handler: usize,
    read_u32: impl Fn(usize) -> Option<u32>,
) -> Option<usize> {
    let ptr = read_u32(node.checked_add(0xC)?)? as usize;
    let rel = read_u32(ptr.checked_sub(4)?)? as usize;
    let insert_addr = ptr.wrapping_add(rel);
    let stored_handler = read_u32(insert_addr.checked_add(3)?)? as usize;
    (stored_handler == handler).then_some(insert_addr)
}

fn ryokucha_dynamic_trigger(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    #[cfg(target_arch = "x86")]
    {
        let Some(node) = super::seh_chain::select_live_seh_game_node(1) else {
            return TriggerOutcome::Miss;
        };
        let Some(insert_addr) =
            ryokucha_dynamic_insert_address(node.node, node.handler, crate::engine::safe_read::u32)
        else {
            return TriggerOutcome::Miss;
        };
        context.install(HookCandidate {
            address: insert_addr,
            config: ryokucha_dynamic_trigger_config(),
        });
        TriggerOutcome::Matched
    }
    #[cfg(not(target_arch = "x86"))]
    {
        let _ = context;
        TriggerOutcome::Miss
    }
}

pub fn ryokucha_dynamic_trigger_request() -> LiveTriggerRequest {
    LiveTriggerRequest::new(
        GLYPH_A_MODULE,
        GLYPH_A_SYMBOL,
        TriggerRearmPolicy::OnInstallFailure,
        ryokucha_dynamic_trigger,
    )
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RyokuchaAdapter;

impl RyokuchaAdapter {
    pub const fn name(self) -> &'static str {
        "Ryokucha"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*_checksum.exe").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ryokucha2Adapter;

impl Ryokucha2Adapter {
    pub const fn name(self) -> &'static str {
        "Ryokucha2"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("sc\\*.scc").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pat = BytePattern::must_parse(RYOKUCHA2_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = super::config::resolve_scan_match(
                    AddressResolution::EnclosingAlignedFunction {
                        back_range: MAX_FUNCTION_SIZE,
                    },
                    range,
                    match_address,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::ryokucha2(),
                    }]);
                }
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(Ryokucha2Adapter, certain = false);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RyokuchaOldAdapter;

impl RyokuchaOldAdapter {
    pub const fn name(self) -> &'static str {
        "Ryokuchaold"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("img\\*.iar"),
                FileEvidence::parse("*.sec5"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        if let Some(candidate) = scenario_player_main(input) {
            DiscoveryResult::Found(vec![candidate])
        } else {
            DiscoveryResult::NoMatch
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScenarioPlayerLastAdapter;

impl ScenarioPlayerLastAdapter {
    pub const fn name(self) -> &'static str {
        "ScenarioPlayer_last"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if check_file_all(
            input,
            &[FileEvidence::parse("*.iar"), FileEvidence::parse("*.sec5")],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        for arm in [
            scenario_player_main,
            scenario_player_xref,
            scenario_player_iyashikei,
        ] {
            if let Some(candidate) = arm(input) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/ryokucha.rs"]
mod tests;
