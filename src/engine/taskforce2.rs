use super::check::FileEvidence;
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    EngineAdapter, ScanInput, process_basename,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_filter_bytes};
use crate::params::{HookParam, HookType};

const SIG_T1: &str = "88 02 42 46 3A C3 74 03 4F 75 F3 3B FB";

const T1_ADDR_OFFSET: usize = 10;
const SIG_T2: &str = "8A 07 89 7D ?? 84 C0 0F";

const SIG_EMBED: &str = "8D BE A8 02 00 00 68 00 10 00 00 57 E8";
const EMBED_ADDR_OFFSET: usize = 12;

const CAPACITY_STACK_SLOT: usize = 1;
const SOURCE_TEXT_STACK_SLOT: usize = 2;
const SCENARIO_TEXT_STACK_SLOT: usize = 12;

pub fn taskforce2_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    all_ascii_filter_bytes(buffer);
}

pub fn taskforce2_embed_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    const SCENARIO_ROLE: usize = 1;
    const OTHER_ROLE: usize = 3;

    let capacity = unsafe { context.read_stack_slot(CAPACITY_STACK_SLOT) }.unwrap_or(0) as i32;
    let text_addr = unsafe { context.read_stack_slot(SOURCE_TEXT_STACK_SLOT) }.unwrap_or(0);
    if capacity <= 0 || text_addr == 0 {
        return;
    }
    if crate::engine::safe_read::u8(text_addr).unwrap_or(0) == 0 {
        return;
    }

    let scenario_addr = unsafe { context.read_stack_slot(SCENARIO_TEXT_STACK_SLOT) }.unwrap_or(0);
    *split = Some(if text_addr == scenario_addr {
        SCENARIO_ROLE
    } else {
        OTHER_ROLE
    });

    let bytes = crate::engine::safe_read::c_string(text_addr, 16 * 1024);
    buffer.assign_bytes(&bytes);
}

pub(crate) fn taskforce2_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let slot_address = context.stack_slot_address(SOURCE_TEXT_STACK_SLOT)?;
    let capacity = unsafe { context.read_stack_slot(CAPACITY_STACK_SLOT) }? as i32;

    let translated = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);

    let mut new_data = translated.to_vec();
    if capacity > 0 && new_data.len() >= capacity as usize {
        new_data.truncate((capacity as usize) - 1);
    }
    new_data.push(0);

    Some(EmbedWrite::memory(slot_address, new_data))
}

impl HookConfig {
    pub fn taskforce2_t1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Taskforce2",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(taskforce2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn taskforce2_t2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Taskforce2",
            hook_type: HookType::USING_STRING.union(HookType::USING_SPLIT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Edi),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Eax),
                indirect: None,
            }),
            filter: Some(taskforce2_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn embed_taskforce() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedTaskforce",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(taskforce2_embed_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Taskforce2Adapter;

impl Taskforce2Adapter {
    pub const fn name(self) -> &'static str {
        "Taskforce2"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        if FileEvidence::parse("Taskforce2.exe").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        use super::config::run_all_strategies;
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        run_all_strategies(vec![
            Box::new(move || strategy_t1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || strategy_t2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || strategy_embed(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn strategy_t1(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let pat = BytePattern::must_parse(SIG_T1);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: addr.wrapping_add(T1_ADDR_OFFSET),
                config: HookConfig::taskforce2_t1(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

fn strategy_t2(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let pat = BytePattern::must_parse(SIG_T2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: addr,
                config: HookConfig::taskforce2_t2(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

fn strategy_embed(input: &dyn ScanInput) -> DiscoveryResult {
    let mut candidates = Vec::new();
    let pat = BytePattern::must_parse(SIG_EMBED);
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            candidates.push(HookCandidate {
                address: addr.wrapping_add(EMBED_ADDR_OFFSET),
                config: HookConfig::embed_taskforce(),
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

impl EngineAdapter for Taskforce2Adapter {
    type Candidate = HookCandidate;

    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn detect_with_scan(&self, input: &dyn ScanInput) -> Option<DetectionResult> {
        super::require_arch!(input, Architecture::X86, DetectionResult, option);
        let process = input.process_name()?;
        let basename = process_basename(process).to_ascii_lowercase();
        if basename.contains("taskforce2") || basename.starts_with("taskfo~") {
            Some(DetectionResult::Match)
        } else {
            None
        }
    }

    fn discover(&self, input: &dyn ScanInput) -> DiscoveryResult {
        (*self).discover(input)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/taskforce2.rs"]
mod tests;
