use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::embed::HookFontType;
use crate::engine::pipeline::FIXED_SPLIT_VALUE;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

pub const RESIDENT_MODULE: &str = "resident.dll";

pub const PRINT_SUB_1_SYMBOL: &str = "?printSub@RetouchPrintManager@@AAE_NPBDAAVUxPrintData@@K@Z";

pub const PRINT_SUB_2_SYMBOL: &str = "?printSub@RetouchPrintManager@@AAEXPBDKAAH1@Z";

pub const FC_MESSAGE_SYMBOL: &str = "?message@FCProjectAdvSystem@@UAEXPBDH@Z";

pub const FC_NAME_SYMBOL: &str = "?name@FCProjectAdvSystem@@UAEXPBD0H@Z";

pub const RETOUCH_EMBED_HOOK_FONT: HookFontType = HookFontType::F_GET_GLYPH_OUTLINE_A;
const HISTORY_SIG: &str = "8b 44 24 04 6a 02 6a 00 6a 00 6a 00 50 e8";

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

pub fn special_hook_retouch1(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let (eax, ebx) = (context.eax, context.ebx);
    #[cfg(target_arch = "x86_64")]
    let (eax, ebx) = (context.rax, context.rbx);
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let (eax, ebx) = (0usize, 0usize);

    let Some(text_ptr) = (unsafe { context.read_stack_slot(1) }) else {
        return;
    };
    if text_ptr == 0 {
        return;
    }
    let text = read_c_string(text_ptr);
    *split = Some(if eax == 0 {
        FIXED_SPLIT_VALUE * 2
    } else if ebx == 0 {
        FIXED_SPLIT_VALUE
    } else {
        FIXED_SPLIT_VALUE * 3
    });
    buffer.assign_bytes(&text);
}

fn read_c_string(ptr: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE)
}

fn print_sub_flags() -> HookType {
    HookType::USING_STRING
        .union(HookType::NO_CONTEXT)
        .union(HookType::EMBED_ABLE)
        .union(HookType::EMBED_AFTER_NEW)
        .union(HookType::EMBED_DYNA_SJIS)
}

fn stack1_config(name: &'static str, hook_type: HookType) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name,
        hook_type,
        extraction: ExtractionSpec::new(
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

pub fn retouch1_config() -> HookConfig {
    let mut config = stack1_config("Retouch1", print_sub_flags());
    config.text_fun = Some(special_hook_retouch1);
    config
}

pub fn retouch2_config() -> HookConfig {
    stack1_config("Retouch2", print_sub_flags())
}

fn fc_config(name: &'static str) -> HookConfig {
    stack1_config(name, HookType::USING_STRING)
}

fn resident_ranges(input: &dyn ScanInput) -> Vec<ScanRange> {
    let mut ranges: Vec<_> = input
        .ranges()
        .iter()
        .filter(|range| range.is_module(RESIDENT_MODULE) && range.executable)
        .cloned()
        .collect();
    ranges.sort_by_key(|range| range.base);
    let mut merged: Vec<ScanRange> = Vec::new();
    for range in ranges {
        if let Some(previous) = merged.last_mut()
            && previous.is_module(RESIDENT_MODULE)
            && previous.base.checked_add(previous.bytes.len()) == Some(range.base)
        {
            std::sync::Arc::make_mut(&mut previous.bytes).extend_from_slice(&range.bytes);
        } else {
            merged.push(range);
        }
    }
    merged
}

pub fn history_candidates(input: &dyn ScanInput) -> Vec<HookCandidate> {
    if input.architecture() != Architecture::X86 {
        return Vec::new();
    }
    let pattern = BytePattern::parse(HISTORY_SIG).expect("Retouch History signature is valid");
    for range in resident_ranges(input) {
        let Some(offset) = pattern.find(&range.bytes) else {
            continue;
        };
        let call_offset = offset + pattern.len() - 1;
        let Some(rel_bytes) = range.bytes.get(call_offset + 1..call_offset + 5) else {
            continue;
        };
        let rel = i32::from_le_bytes(rel_bytes.try_into().expect("rel32 is four bytes"));
        let Some(call) = range.base.checked_add(call_offset) else {
            continue;
        };
        let address = (call as u32).wrapping_add(5).wrapping_add(rel as u32) as usize;
        return vec![HookCandidate {
            address,
            config: stack1_config("RetouchHistory", print_sub_flags()),
        }];
    }
    Vec::new()
}

pub fn retouch_attach(
    print_sub_1: Option<usize>,
    print_sub_2: Option<usize>,
    fc_message: Option<usize>,
    fc_name: Option<usize>,
) -> Vec<HookCandidate> {
    retouch_attach_ordered(None, print_sub_1, print_sub_2, fc_message, fc_name)
}

fn retouch_attach_ordered(
    input: Option<&dyn ScanInput>,
    print_sub_1: Option<usize>,
    print_sub_2: Option<usize>,
    fc_message: Option<usize>,
    fc_name: Option<usize>,
) -> Vec<HookCandidate> {
    let mut candidates = Vec::new();
    if let Some(address) = print_sub_1 {
        candidates.push(HookCandidate {
            address,
            config: retouch1_config(),
        });
    }
    if let Some(address) = print_sub_2 {
        candidates.push(HookCandidate {
            address,
            config: retouch2_config(),
        });
    }
    if let Some(input) = input {
        candidates.extend(history_candidates(input));
    }

    if !candidates.is_empty() {
        return candidates;
    }
    if let (Some(message), Some(name)) = (fc_message, fc_name) {
        candidates.push(HookCandidate {
            address: message,
            config: fc_config("FCProjectAdvSystem::message"),
        });
        candidates.push(HookCandidate {
            address: name,
            config: fc_config("FCProjectAdvSystem::name"),
        });
    }
    candidates
}

pub fn retouch_attach_with_scan(
    input: &dyn ScanInput,
    print_sub_1: Option<usize>,
    print_sub_2: Option<usize>,
    fc_message: Option<usize>,
    fc_name: Option<usize>,
) -> Vec<HookCandidate> {
    retouch_attach_ordered(Some(input), print_sub_1, print_sub_2, fc_message, fc_name)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RetouchAdapter;

impl RetouchAdapter {
    pub const fn name(self) -> &'static str {
        "Retouch"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> super::check::CheckBy {
        super::check::CheckBy::custom(|_| false)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        DetectionResult::NoMatch
    }

    pub fn discover_exports(
        self,
        print_sub_1: Option<usize>,
        print_sub_2: Option<usize>,
        fc_message: Option<usize>,
        fc_name: Option<usize>,
    ) -> DiscoveryResult {
        let candidates = retouch_attach(print_sub_1, print_sub_2, fc_message, fc_name);
        DiscoveryResult::from_candidates(candidates)
    }

    pub fn discover_with_scan(
        self,
        input: &dyn ScanInput,
        print_sub_1: Option<usize>,
        print_sub_2: Option<usize>,
        fc_message: Option<usize>,
        fc_name: Option<usize>,
    ) -> DiscoveryResult {
        let candidates =
            retouch_attach_with_scan(input, print_sub_1, print_sub_2, fc_message, fc_name);
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/retouch.rs"]
mod tests;
