use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    SplitSpec, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::install::{DynamicHookContext, LiveTriggerRequest, TriggerOutcome, TriggerRearmPolicy};
use crate::params::HookType;
use crate::sync::LockExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub const TEXT_OUT_A_MODULE: &str = "gdi32.dll";
pub const TEXT_OUT_A_SYMBOL: &str = "TextOutA";
pub const GET_TEXT_EXTENT_POINT32_A_MODULE: &str = "gdi32.dll";
pub const GET_TEXT_EXTENT_POINT32_A_SYMBOL: &str = "GetTextExtentPoint32A";

pub type DiscoveryResult = CommonDiscoveryResult<super::config::HookCandidate>;

impl HookConfig {
    pub fn caramel_box2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CaramelBox",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CaramelBox2Adapter;

impl CaramelBox2Adapter {
    pub const fn name(self) -> &'static str {
        "CaramelBox2"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn discover(self, _input: &dyn ScanInput) -> DiscoveryResult {
        DiscoveryResult::NoMatch
    }
}

#[derive(Clone)]
struct CaramelBox2TriggerState {
    done: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    addresses: Arc<Mutex<Vec<usize>>>,
}

impl CaramelBox2TriggerState {
    fn new() -> Self {
        Self {
            done: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(false)),
            addresses: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn record(&self, address: usize) {
        let mut addresses = self.addresses.lock_ignore_poison();
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }

    fn complete(&self) {
        if self.done.swap(true, Ordering::AcqRel) {
            return;
        }
        let addresses = self.addresses.lock_ignore_poison().clone();
        for address in addresses {
            crate::install::disarm_trigger(address);
        }
    }
}

fn live_enclosing_aligned_function(address: usize) -> Option<usize> {
    let start = address.saturating_sub(MAX_FUNCTION_SIZE) & !0xf;
    let length = address.checked_sub(start)?.checked_add(0x10)?;
    let bytes = crate::engine::safe_read::bytes(start, length)?;
    let range = ScanRange::new(start, bytes, true)?;
    find_enclosing_aligned_function(&range, address, MAX_FUNCTION_SIZE)
}

fn caramel_box2_scan(context: &mut DynamicHookContext<'_>) -> TriggerOutcome {
    let stack = context.hook().stack as usize;
    let Some(return_address) = crate::engine::safe_read::usize(stack) else {
        return TriggerOutcome::Miss;
    };
    let Some(address) = live_enclosing_aligned_function(return_address) else {
        return TriggerOutcome::Miss;
    };
    context.install(HookCandidate {
        address,
        config: HookConfig::caramel_box2(),
    });
    TriggerOutcome::Matched
}

fn caramel_box2_trigger(
    context: &mut DynamicHookContext<'_>,
    state: &CaramelBox2TriggerState,
) -> TriggerOutcome {
    state.record(context.trigger_address());
    if state.done.load(Ordering::Acquire) {
        context.prevent_rearm();
        return TriggerOutcome::Miss;
    }
    if state.running.swap(true, Ordering::AcqRel) {
        return TriggerOutcome::Miss;
    }
    let outcome = caramel_box2_scan(context);
    state.running.store(false, Ordering::Release);
    if outcome == TriggerOutcome::Matched {
        state.complete();
    }
    outcome
}

pub fn caramel_box2_trigger_requests() -> Vec<LiveTriggerRequest> {
    let state = CaramelBox2TriggerState::new();
    let state_extent = state.clone();
    vec![
        LiveTriggerRequest::new(
            TEXT_OUT_A_MODULE,
            TEXT_OUT_A_SYMBOL,
            TriggerRearmPolicy::OnMiss,
            move |context| caramel_box2_trigger(context, &state),
        ),
        LiveTriggerRequest::new(
            GET_TEXT_EXTENT_POINT32_A_MODULE,
            GET_TEXT_EXTENT_POINT32_A_SYMBOL,
            TriggerRearmPolicy::OnMiss,
            move |context| caramel_box2_trigger(context, &state_extent),
        ),
    ]
}

#[cfg(test)]
#[path = "../../tests/unit/engine/caramelbox2.rs"]
mod tests;
